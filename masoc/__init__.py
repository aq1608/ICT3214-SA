"""MA-SOC: the multi-agent SOC testbed + framework-agnostic defence core.

Import policy (see design.md §1): `masoc.core` is pure Python with NO
third-party or agent-framework imports. Frameworks live only in
`masoc.drivers.*`. Keep this __init__ import-light so importing the package
never drags in optional deps (strands / langgraph / elasticsearch / pydantic).
"""
__all__ = ["core", "tools"]
