"""
general — Binary Ninja analysis modules for general-purpose malware.

Modules
-------
dynamic_resolution      Detect LoadLibrary→GetProcAddress chains, hashed API names, LdrGetProcedureAddress
api_call_graph          Map suspicious API call sites; detect injection triads and function hotspots
obfuscation_heuristics  XOR density, cyclomatic complexity, no-call stubs, wide switch tables, size outliers
"""
