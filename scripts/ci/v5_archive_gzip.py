"""Bounded ingestion of one gzip stream inside an authenticated package.

The caller checks the returned offset against the container boundary.
"""

import zlib


class GzipStream:
    """Decode one stream and track its exact compressed end, including the trailer."""

    def __init__(self, data: memoryview, limit: int):
        self.data = data
        self.remaining = limit
        self.offset = 0
        self.decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)

    def read(self, size: int) -> bytes:
        chunks = []
        while size and not self.decoder.eof:
            # Limit compressed input too. zlib copies the unconsumed suffix
            # when a read reaches its output bound before the next header.
            chunk = self.data[self.offset:self.offset + 65536]
            try:
                part = self.decoder.decompress(chunk, min(size, self.remaining + 1, 1 << 20))
            except zlib.error as exc:
                raise ValueError("invalid package gzip stream") from exc
            tail = self.decoder.unused_data if self.decoder.eof else self.decoder.unconsumed_tail
            consumed = len(chunk) - len(tail)
            if (not consumed and not part) or len(part) > self.remaining:
                raise ValueError("truncated or excessive package gzip stream")
            self.offset += consumed
            self.remaining -= len(part)
            size -= len(part)
            chunks.append(part)
        return b"".join(chunks)

    def read_exact(self, size: int) -> bytes:
        if size > self.remaining:
            raise ValueError("package expansion exceeds its limit")
        data = self.read(size)
        if len(data) != size:
            raise ValueError("truncated package record")
        return data
