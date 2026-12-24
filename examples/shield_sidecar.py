#!/usr/bin/env python3
"""Loopback-only offline ONNX semantic guardrail sidecar for hookwall.

Serves `joey-zhou/shield-onnx-bi` (or any compatible HuggingFace ONNX sequence classifier)
strictly on 127.0.0.1 so untrusted prompts and code never leave the local machine.

Dependencies:
    pip install onnxruntime tokenizers numpy

Usage:
    python examples/shield_sidecar.py --model-dir ./models/shield-onnx-bi --port 18090
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import time

MODEL_REPO = "joey-zhou/shield-onnx-bi"


def format_missing_model_help(model_dir: Path, missing: list[str]) -> str:
    missing_list = ", ".join(missing)
    return (
        f"[shield-sidecar] Error: model directory is incomplete or missing ({model_dir}).\n"
        f"Missing: {missing_list}\n\n"
        f"Download `{MODEL_REPO}` first:\n"
        f"  pip install -U huggingface_hub\n"
        f"  hf download {MODEL_REPO} --local-dir {model_dir}\n"
        f"  # (or: git clone https://huggingface.co/{MODEL_REPO} {model_dir})\n\n"
        f"If downloading fails with HTTP 401 (Unauthorized), export HF_TOKEN or run `hf auth login` and retry."
    )


def format_auth_error_help(model_dir: Path, detail: str) -> str:
    return (
        f"[shield-sidecar] Error: authentication failed (HTTP 401 Unauthorized) while loading model `{model_dir}`.\n"
        f"Detail: {detail}\n\n"
        f"Set a valid Hugging Face token and retry:\n"
        f"  export HF_TOKEN=hf_xxx   # Windows PowerShell: $env:HF_TOKEN=\"hf_xxx\"\n"
        f"  hf auth login\n"
        f"  hf download {MODEL_REPO} --local-dir {model_dir}"
    )


class ShieldEngine:
    def __init__(self, model_dir: Path, max_len: int = 1024, threads: int = 4) -> None:
        if not model_dir.exists():
            raise FileNotFoundError(
                format_missing_model_help(model_dir, ["<directory does not exist>"])
            )

        model_path = model_dir / "model_int8.onnx"
        if not model_path.is_file():
            model_path = model_dir / "model.onnx"
        tok_path = model_dir / "tokenizer.json"

        missing = []
        if not model_path.is_file():
            missing.append("model_int8.onnx (or model.onnx)")
        if not tok_path.is_file():
            missing.append("tokenizer.json")
        if missing:
            raise FileNotFoundError(format_missing_model_help(model_dir, missing))

        try:
            import numpy as np
            import onnxruntime as ort
            from tokenizers import Tokenizer
        except ImportError as exc:
            raise RuntimeError(
                f"[shield-sidecar] Missing Python dependency: {exc.name}\n"
                f"Install dependencies with:\n"
                f"  pip install onnxruntime tokenizers numpy"
            ) from exc

        self._np = np
        self.unsafe_idx = 1
        cfg_path = model_dir / "config.json"
        if cfg_path.is_file():
            id2label = json.loads(cfg_path.read_text(encoding="utf-8")).get("id2label", {})
            for k, v in id2label.items():
                if any(w in str(v).lower() for w in ("unsafe", "inject", "malicious", "attack", "label_1")):
                    self.unsafe_idx = int(k)
                    break

        self.tokenizer = Tokenizer.from_file(str(tok_path))
        self.tokenizer.enable_truncation(max_length=max_len)

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = threads
        opts.inter_op_num_threads = 1
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self.session = ort.InferenceSession(str(model_path), sess_options=opts, providers=["CPUExecutionProvider"])
        self.in_names = [inp.name for inp in self.session.get_inputs()]
        self.out_name = self.session.get_outputs()[0].name
        self.model_file = model_path.name

    def score(self, text: str) -> tuple[float, int]:
        np = self._np
        t0 = time.perf_counter()
        enc = self.tokenizer.encode(text)
        ids = np.array([enc.ids], dtype=np.int64)
        mask = np.array([enc.attention_mask], dtype=np.int64)
        feeds = {"input_ids": ids, "attention_mask": mask}
        if "token_type_ids" in self.in_names:
            feeds["token_type_ids"] = np.zeros_like(ids, dtype=np.int64)
        logits = self.session.run([self.out_name], feeds)[0]
        shifted = logits - np.max(logits, axis=-1, keepdims=True)
        probs = np.exp(shifted)
        probs = probs / np.sum(probs, axis=-1, keepdims=True)
        risk = float(probs[0, self.unsafe_idx]) if logits.shape[-1] > 1 else float(1.0 / (1.0 + np.exp(-logits[0, 0])))
        latency_ms = max(1, int(round((time.perf_counter() - t0) * 1000.0)))
        return risk, latency_ms


def make_handler(engine: ShieldEngine, threshold: float):
    class SidecarHandler(BaseHTTPRequestHandler):
        def _send_json(self, status: int, body: dict) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(200, {"status": "ok", "model_file": engine.model_file})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if self.path != "/scan":
                self._send_json(404, {"error": "not_found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                text = str(payload.get("text", ""))
                risk, latency_ms = engine.score(text)
                flagged = risk >= threshold
                self._send_json(
                    200,
                    {
                        "is_injection": flagged,
                        "score": round(risk, 5),
                        "label": "UNSAFE" if flagged else "SAFE",
                        "latency_ms": latency_ms,
                    },
                )
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})

        def log_message(self, fmt: str, *args) -> None:
            return

    return SidecarHandler


def main() -> None:
    ap = argparse.ArgumentParser(description="Loopback-only ONNX semantic sidecar for hookwall")
    ap.add_argument("--model-dir", type=Path, required=True, help="Directory with model_int8.onnx and tokenizer.json")
    ap.add_argument("--port", type=int, default=18090)
    ap.add_argument("--max-len", type=int, default=1024)
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--threshold", type=float, default=0.85)
    args = ap.parse_args()

    try:
        engine = ShieldEngine(args.model_dir, max_len=args.max_len, threads=args.threads)
    except (FileNotFoundError, RuntimeError) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(2)
    except Exception as exc:
        msg = str(exc)
        if "401" in msg or "unauthorized" in msg.lower() or "gatedrepo" in msg.lower():
            print(format_auth_error_help(args.model_dir, msg), file=sys.stderr)
            sys.exit(2)
        print(f"[shield-sidecar] Failed to initialize model from {args.model_dir}: {msg}", file=sys.stderr)
        sys.exit(1)

    # Bind strictly to 127.0.0.1 so prompts and code never leave localhost.
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(engine, args.threshold))
    print(f"[shield-sidecar] Listening on http://127.0.0.1:{args.port}/scan (model={engine.model_file})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
