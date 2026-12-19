from webproof.models import ScanConfig


def confirm_scan(cfg: ScanConfig, input_fn=input, print_fn=print) -> bool:
    """In target/scope và chỉ cho chạy khi người dùng gõ đúng "yes"."""
    print_fn("=" * 60)
    print_fn("WebProof sắp quét chủ động target sau:")
    print_fn(f"  Target         : {cfg.target}")
    print_fn(f"  Scope (host)   : {', '.join(cfg.scope_hosts)}")
    print_fn(f"  Chế độ quét    : {cfg.scan_mode}")
    print_fn(f"  Mục kiểm tra   : {', '.join(cfg.enabled_checks)}")
    print_fn("Chỉ quét hệ thống bạn sở hữu hoặc có văn bản cho phép của chủ sở hữu.")
    print_fn("=" * 60)
    try:
        answer = input_fn('Gõ "yes" để xác nhận đã được phép quét: ')
    except EOFError:
        return False
    return answer.strip() == "yes"
