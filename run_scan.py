"""CLI chính: nạp config, yêu cầu consent, chạy Engine và ghi results.json."""

from __future__ import annotations

import argparse
import logging
from pathlib import Path

from webproof.config_loader import load_config
from webproof.engine import run
from webproof.llm_interface import create_adapter
from webproof.reporter import write_report, write_html_report, result_to_dict


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="webproof", description="WebProof authorized lab scan")
    parser.add_argument("--config", default="config.yaml", help="đường dẫn config YAML")
    parser.add_argument("--output", default="output/results.json", help="đường dẫn results JSON")
    parser.add_argument("--log-level", default="INFO", choices=("DEBUG", "INFO", "WARNING", "ERROR"))
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=getattr(logging, args.log_level))
    cfg = load_config(args.config)
    result = run(cfg)
    llm = create_adapter({
        "use_llm": cfg.use_llm,
        "llm_model": cfg.llm_model,
        "llm_url": cfg.llm_url,
        "llm_timeout": cfg.llm_timeout,
    })
    output = Path(args.output)
    report = result_to_dict(result, llm=llm,
                            progress_fn=lambda phase, detail, **kw: print(f"  [{phase}] {detail}"))
    path = write_report(result, output, report=report)
    html_path = write_html_report(result, output.with_suffix(".html"), report=report)
    print(f"Đã ghi báo cáo: {path}")
    print(f"Đã ghi HTML: {html_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

