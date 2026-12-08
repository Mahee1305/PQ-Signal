"""Thin wrappers around cryptographic libraries.

This package is the only place that calls cryptography libraries directly.
The rest of the protocol uses these functions, so every primitive can be
tested against official vectors and replaced in one place.
"""
