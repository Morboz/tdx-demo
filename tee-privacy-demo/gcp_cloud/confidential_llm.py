#!/usr/bin/env python3
"""
Phase 4: Confidential LLM Inference Engine & NVIDIA GPU CC Hardware Probe.

Supports:
  1. `mock` (default for unit tests / fast CI): deterministic RAG-grounded synthesis.
  2. `llama_cpp` (real GGUF inference via llama-cpp-python):
       - Loads decrypted weights strictly from RAM tmpfs (`LoadedModelHandle.ram_path`).
       - On GCP `a3-highgpu-1g` (NVIDIA H100 80GB Confidential Computing), offloads all
         transformer layers (`n_gpu_layers=-1`) into H100 HBM3 encrypted VRAM.
       - On `c3-standard-4` (Intel TDX CPU), runs cleanly in TDX encrypted host RAM.
  3. Hardware GPU CC Probe (`probe_gpu_cc_status()`):
       - Queries `nvidia-smi conf-compute -f` when an NVIDIA GPU is present.
       - If `REQUIRE_GPU_CC=true` and `cc_mode != "ON"`, enforces Fail-Closed startup rejection.
"""

from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import dataclass
from typing import List, Optional, Protocol

from gcp_cloud.encrypted_rag import RetrievedMemory
from gcp_cloud.model_vault import LoadedModelHandle


@dataclass
class GpuCcStatus:
    gpu_present: bool
    cc_mode: str  # "ON", "OFF", "DEVTOOLS", or "CPU_TDX_ONLY"
    gpu_name: str
    driver_version: str


def probe_gpu_cc_status() -> GpuCcStatus:
    """Inspect real NVIDIA H100 Confidential Computing state via nvidia-smi when available."""
    if not shutil.which("nvidia-smi"):
        return GpuCcStatus(
            gpu_present=False,
            cc_mode="CPU_TDX_ONLY",
            gpu_name="none",
            driver_version="none",
        )
    gpu_name = "unknown"
    driver_ver = "unknown"
    cc_mode = "OFF"
    try:
        out = subprocess.check_output(
            ["nvidia-smi", "--query-gpu=name,driver_version", "--format=csv,noheader"],
            text=True,
            timeout=5,
        ).strip()
        if out:
            parts = [p.strip() for p in out.splitlines()[0].split(",")]
            gpu_name = parts[0] if len(parts) > 0 else "unknown"
            driver_ver = parts[1] if len(parts) > 1 else "unknown"
    except Exception:
        pass

    try:
        cc_out = subprocess.check_output(
            ["nvidia-smi", "conf-compute", "-f"],
            text=True,
            timeout=5,
        ).strip()
        if "ON" in cc_out.upper():
            cc_mode = "ON"
        elif "DEVTOOLS" in cc_out.upper():
            cc_mode = "DEVTOOLS"
        else:
            cc_mode = "OFF"
    except Exception:
        cc_mode = "OFF"

    return GpuCcStatus(
        gpu_present=True,
        cc_mode=cc_mode,
        gpu_name=gpu_name,
        driver_version=driver_ver,
    )


@dataclass
class InferenceResult:
    reply_text: str
    llm_backend: str
    model_id: str
    model_sha256: str
    gpu_cc_mode: str
    inference_ms: int


class ConfidentialLlmEngine(Protocol):
    backend_name: str
    model_id: str
    model_sha256: str
    gpu_cc_status: GpuCcStatus

    def generate(
        self,
        user_query: str,
        rag_hits: List[RetrievedMemory],
        memory_mode: str,
    ) -> InferenceResult:
        ...

    def close(self) -> None:
        ...


def build_rag_messages(user_query: str, rag_hits: List[RetrievedMemory], memory_mode: str) -> List[dict]:
    system_prompt = (
        "你是运行在机密计算（Intel TDX / NVIDIA Confidential GPU）内的 Even G2 智能眼镜私人语音助手。"
        "请用简洁、自然、准确的中文回答用户问题（不超过 80 字）。"
    )
    if rag_hits:
        ctx_lines = [f"- [相关度 {h.score:.2f}] {h.text}" for h in rag_hits]
        system_prompt += "\n以下是从用户加密记忆库中检索到的最相关历史记忆：\n" + "\n".join(ctx_lines)
    elif memory_mode == "ephemeral":
        system_prompt += "\n当前为无痕模式，不访问也不写入历史记忆。"
    return [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_query},
    ]


class MockConfidentialLlmEngine:
    """Fast deterministic engine for unit tests and lightweight single-node/cluster verification."""

    def __init__(
        self,
        gpu_cc_status: Optional[GpuCcStatus] = None,
        model_handle: Optional[LoadedModelHandle] = None,
    ) -> None:
        self.backend_name = "mock"
        self.gpu_cc_status = gpu_cc_status or probe_gpu_cc_status()
        self._handle = model_handle
        self.model_id = model_handle.model_id if model_handle else "mock-tdx-assistant"
        self.model_sha256 = model_handle.plaintext_sha256 if model_handle else "none"

    def generate(
        self,
        user_query: str,
        rag_hits: List[RetrievedMemory],
        memory_mode: str,
    ) -> InferenceResult:
        t0 = time.perf_counter()
        if memory_mode == "ephemeral":
            reply = (
                f"[GCP-TDX-TEE][无痕模式] 已在 Intel TDX 机密内存中即时处理（未传 MK_user、零落盘）："
                f"{user_query}"
            )
        elif rag_hits:
            top = rag_hits[0]
            reply = (
                f"[GCP-TDX-TEE][密态RAG Top-{len(rag_hits)}] 已结合最相关记忆"
                f"（score={top.score:.2f}，{top.text}）回复：{user_query}"
            )
        else:
            reply = f"[GCP-TDX-TEE] 已在 Intel TDX 机密内存中收到并记住：{user_query}"

        elapsed_ms = max(1, int((time.perf_counter() - t0) * 1000))
        return InferenceResult(
            reply_text=reply,
            llm_backend=self.backend_name,
            model_id=self.model_id,
            model_sha256=self.model_sha256,
            gpu_cc_mode=self.gpu_cc_status.cc_mode,
            inference_ms=elapsed_ms,
        )

    def close(self) -> None:
        if self._handle is not None:
            self._handle.cleanup()


class LlamaCppConfidentialLlmEngine:
    """
    Real GGUF LLM inference via llama-cpp-python inside Intel TDX RAM or NVIDIA H100 CC VRAM.
    Weights are loaded strictly from `LoadedModelHandle.ram_path` (decrypted in RAM tmpfs).
    """

    def __init__(
        self,
        model_handle: LoadedModelHandle,
        gpu_cc_status: Optional[GpuCcStatus] = None,
        n_ctx: int = 2048,
        n_threads: int = 4,
    ) -> None:
        from llama_cpp import Llama  # type: ignore[import-not-found]

        self.backend_name = "llama_cpp"
        self._handle = model_handle
        self.model_id = model_handle.model_id
        self.model_sha256 = model_handle.plaintext_sha256
        self.gpu_cc_status = gpu_cc_status or probe_gpu_cc_status()

        # Offload all layers to H100 HBM3 VRAM when running on GPU CC; CPU threads otherwise
        n_gpu_layers = -1 if self.gpu_cc_status.gpu_present else 0
        self._llm = Llama(
            model_path=str(model_handle.ram_path),
            n_ctx=n_ctx,
            n_threads=n_threads,
            n_gpu_layers=n_gpu_layers,
            verbose=False,
        )

    def generate(
        self,
        user_query: str,
        rag_hits: List[RetrievedMemory],
        memory_mode: str,
    ) -> InferenceResult:
        t0 = time.perf_counter()
        messages = build_rag_messages(user_query, rag_hits, memory_mode)
        out = self._llm.create_chat_completion(
            messages=messages,
            max_tokens=128,
            temperature=0.2,
        )
        reply = str(out["choices"][0]["message"]["content"]).strip()
        elapsed_ms = max(1, int((time.perf_counter() - t0) * 1000))
        return InferenceResult(
            reply_text=reply,
            llm_backend=self.backend_name,
            model_id=self.model_id,
            model_sha256=self.model_sha256,
            gpu_cc_mode=self.gpu_cc_status.cc_mode,
            inference_ms=elapsed_ms,
        )

    def close(self) -> None:
        self._handle.cleanup()
