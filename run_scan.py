"""CLI chính: nạp config, yêu cầu consent, chạy Engine và ghi results.json."""

from __future__ import annotations

import argparse
import logging
from datetime import datetime, timezone
from pathlib import Path

from webproof import db
from webproof.config_loader import load_config
from webproof.engine import run
from webproof.llm_interface import create_adapter
from webproof.reporter import write_report, write_html_report, result_to_dict

logger = logging.getLogger(__name__)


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
    _luu_vao_db(result, report, output)
    return 0


def _luu_vao_db(result, report: dict, output: Path) -> None:
    """Ghi bản lưu trữ có dấu thời gian + ghi DB, để lần quét CLI LÊN ĐƯỢC giao diện.

    Trước đây việc này chỉ có trong ``dashboard/app.py::_save_scan``, tức CHỈ lần quét
    bấm từ dashboard mới vào DB. Mọi lần quét chạy bằng ``scripts/scan-ba-lab.sh`` (tức
    gần như toàn bộ các lần quét thật) đều không được ghi, nên trang Lịch sử đứng im ở
    24/12 trong khi đã quét hàng chục lượt sau đó. Xem lỗi #53.

    Hai việc, cố ý làm đúng như dashboard để hai đường cho ra cùng một trạng thái:
      - ``report_path`` trỏ vào BẢN LƯU TRỮ chứ không phải file ``--output``: file kia sẽ
        bị lần quét sau của cùng lab ghi đè, còn bản lưu trữ thì không — mà đó mới là nơi
        giữ cặp request/response và ảnh chụp mà DB cố ý không chứa.
      - Tên bản lưu trữ theo đúng mẫu ``results_<YYYYmmdd>_<HHMMSS>.json`` để dashboard
        mở được qua ``?scan=`` (nó lọc tên bằng regex, tên khác sẽ bị từ chối).
    """
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    archive = output.parent / f"results_{ts}.json"
    try:
        write_report(result, archive, report=report)
    except OSError as e:
        logger.warning("Không ghi được bản lưu trữ %s: %s", archive, e)
        archive = output
    try:
        with db.open_db() as conn:
            scan_id = db.save_report(conn, report, report_path=str(archive))
        print(f"Đã lưu vào DB: scan_id={scan_id} (hiện trên trang Lịch sử của dashboard)")
    except Exception as e:  # noqa: BLE001 — hỏng DB không được làm hỏng cả lần quét
        logger.warning("Lưu DB lỗi (bỏ qua, báo cáo JSON vẫn đủ): %s", e)


if __name__ == "__main__":
    raise SystemExit(main())

