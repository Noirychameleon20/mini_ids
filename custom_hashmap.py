"""
custom_hashmap.py
-----------------
A user-defined HashMap implementation using separate chaining.
Avoids Python's built-in dict to satisfy coursework requirements.
"""


class _Node:
    """Internal node for chaining within a bucket."""

    def __init__(self, key, value):
        self.key = key
        self.value = value
        self.next = None


class CustomHashMap:
    """
    A custom hash map (hash table) using separate chaining for collision resolution.

    Time complexity:
        - get()    : O(1) average, O(n) worst
        - set()    : O(1) average, O(n) worst
        - delete() : O(1) average, O(n) worst
    """

    DEFAULT_CAPACITY = 64

    def __init__(self, capacity=DEFAULT_CAPACITY):
        self._capacity = capacity
        self._buckets = [None] * self._capacity
        self._size = 0

    # ── Internal ─────────────────────────────────────────────
    def _hash(self, key):
        """Polynomial rolling hash mapped to bucket index."""
        h = 0
        for ch in str(key):
            h = (h * 31 + ord(ch)) % self._capacity
        return h

    def _find_node(self, bucket_idx, key):
        """Walk the chain and return (prev, node) or (prev, None) if not found."""
        prev = None
        cur = self._buckets[bucket_idx]
        while cur:
            if cur.key == key:
                return prev, cur
            prev = cur
            cur = cur.next
        return prev, None

    # ── Public API ────────────────────────────────────────────
    def set(self, key, value):
        """Insert or update a key-value pair."""
        idx = self._hash(key)
        _, node = self._find_node(idx, key)
        if node:
            node.value = value          # update existing
        else:
            new_node = _Node(key, value)
            new_node.next = self._buckets[idx]
            self._buckets[idx] = new_node
            self._size += 1

    def get(self, key, default=None):
        """Return value for key, or default if not found."""
        idx = self._hash(key)
        _, node = self._find_node(idx, key)
        return node.value if node else default

    def delete(self, key):
        """Remove key from the map. Returns True if deleted, False if not found."""
        idx = self._hash(key)
        prev, node = self._find_node(idx, key)
        if not node:
            return False
        if prev:
            prev.next = node.next
        else:
            self._buckets[idx] = node.next
        self._size -= 1
        return True

    def contains(self, key):
        """Return True if key exists."""
        idx = self._hash(key)
        _, node = self._find_node(idx, key)
        return node is not None

    def keys(self):
        """Yield all keys."""
        for bucket in self._buckets:
            cur = bucket
            while cur:
                yield cur.key
                cur = cur.next

    def values(self):
        """Yield all values."""
        for bucket in self._buckets:
            cur = bucket
            while cur:
                yield cur.value
                cur = cur.next

    def items(self):
        """Yield (key, value) pairs."""
        for bucket in self._buckets:
            cur = bucket
            while cur:
                yield cur.key, cur.value
                cur = cur.next

    def __len__(self):
        return self._size

    def __repr__(self):
        pairs = [f"{k!r}: {v!r}" for k, v in self.items()]
        return "{" + ", ".join(pairs) + "}"