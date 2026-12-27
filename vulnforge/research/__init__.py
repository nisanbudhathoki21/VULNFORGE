"""Payload research engine (Batch 11 slice).

The engine performs no network I/O. Callers inject a `send` callable, so scope, rate and budget controls
stay with the caller. Only families that have both variant generation and decision logic are registered in
`corpus.FAMILIES`. Corpus-only entries are not allowed.
"""
