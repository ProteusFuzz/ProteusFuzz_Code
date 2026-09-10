coverageAnalysis/
├── api_chains_main.py      # Main entry point
└── chains/                  # Module directory
    ├── __init__.py          # Package initialization
    ├── utils.py             # Utilities (logging, config loading, helpers)
    ├── models.py            # Data models (FunctionInfo class)
    ├── ast_builder.py       # AST parsing and call graph building
    ├── graph_utils.py       # Graph algorithms (BFS for call chains)
    ├── api_matcher.py       # API matching functionality
    └── uncovered_processor.py  # Uncovered functions processing