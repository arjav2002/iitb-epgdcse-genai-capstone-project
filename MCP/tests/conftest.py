import pytest


def pytest_addoption(parser):
    parser.addoption("--full", action="store_true", help="print full tool output")
    parser.addoption("--timeout", type=float, default=120.0, help="per-call timeout in seconds")
