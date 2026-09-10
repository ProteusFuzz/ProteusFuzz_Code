#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Call chain analysis package for coverage analysis.
"""

# Make modules available at package level
from .utils import (
    logger, 
    load_config, 
    load_json,
    create_synthetic_usr,
    group_consecutive_lines,
    get_default_jobs,
    path_resolve
)

from .models import FunctionInfo

from .ast_builder import (
    CallGraphBuilder,
    build_call_graph
)

from .graph_utils import (
    bfs_build_call_chains,
    build_chains_for_func
)

from .api_matcher import (
    load_api_functions,
    match_api_to_usr
)

from .uncovered_processor import (
    process_uncovered_functions
)

__all__ = [
    # utils
    'logger',
    'load_config',
    'load_json',
    'create_synthetic_usr',
    'group_consecutive_lines',
    'get_default_jobs',
    'path_resolve',
    
    # models
    'FunctionInfo',
    
    # ast_builder
    'CallGraphBuilder',
    'build_call_graph',
    
    # graph_utils
    'bfs_build_call_chains',
    'build_chains_for_func',
    
    # api_matcher
    'load_api_functions',
    'match_api_to_usr',
    
    # uncovered_processor
    'process_uncovered_functions'
]