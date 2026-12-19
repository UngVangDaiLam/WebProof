from run_scan import build_parser


def test_cli_parser_defaults():
    args = build_parser().parse_args([])
    assert args.config == "config.yaml"
    assert args.output == "output/results.json"

