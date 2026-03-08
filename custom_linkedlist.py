"""
custom_linkedlist.py
--------------------
A user-defined singly linked list used for the alert history log.
Most-recent alert is always at the head (O(1) prepend).
"""


class ListNode:
    """A single node in the linked list."""

    def __init__(self, data):
        self.data = data
        self.next = None


class CustomLinkedList:
    """
    Singly linked list with O(1) prepend and O(n) traversal.

    Used to store Alert objects in insertion order (newest first).
    """

    def __init__(self):
        self.head = None
        self._size = 0

    def prepend(self, data):
        """Add a new node at the front of the list — O(1)."""
        node = ListNode(data)
        node.next = self.head
        self.head = node
        self._size += 1

    def append(self, data):
        """Add a new node at the tail of the list — O(n)."""
        node = ListNode(data)
        if not self.head:
            self.head = node
        else:
            cur = self.head
            while cur.next:
                cur = cur.next
            cur.next = node
        self._size += 1

    def to_list(self):
        """Return all data values as a Python list (head → tail)."""
        result = []
        cur = self.head
        while cur:
            result.append(cur.data)
            cur = cur.next
        return result

    def clear(self):
        """Remove all nodes."""
        self.head = None
        self._size = 0

    def __len__(self):
        return self._size

    def __iter__(self):
        cur = self.head
        while cur:
            yield cur.data
            cur = cur.next

    def __repr__(self):
        return " -> ".join(str(d) for d in self) + " -> NULL"