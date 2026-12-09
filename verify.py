"""Verify the bytes to be published, independently of the builder's formatter."""
import hashlib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent


def verify(category):
    data = (ROOT/"filters"/(category+".txt")).read_bytes()
    header, marker, body = data.partition(b"! Rules begin\n")
    assert marker and hashlib.sha256(body).hexdigest().encode() in header
    count = int(re.search(rb"(?m)^! Count: (\d+)$",header)[1])
    assert body.count(b"\n") == count
    prior = b""
    examples = set()
    probes = {b"doubleclick.net", b"googleads.g.doubleclick.net", b"exoclick.com",
              b"lovense.com", b"playroom.com.tw", b"www.google.com", b"line.me", b"www.wikipedia.org"}
    restrictions = set((ROOT/"rules/protected.txt").read_bytes().splitlines())
    wanted = set()
    for query in probes:
        parts = query.split(b".")
        wanted.update(b".".join(parts[i:]) for i in range(len(parts)-1))
    for line in body.splitlines():
        if line.startswith(b"||") and line.endswith(b"^"):
            host = line[2:-1]
            if host in wanted:
                examples.update(q for q in probes if q == host or q.endswith(b"."+host))
        else:
            assert line.startswith(b"0.0.0.0 ")
            host = line[8:]
            if host in probes:
                examples.add(host)
        assert host > prior and host not in restrictions, host
        prior = host
    expected = {b"googleads.g.doubleclick.net"} if category == "ads" else {b"lovense.com", b"playroom.com.tw", b"exoclick.com"}
    assert expected <= examples, expected - examples
    assert not ({b"www.google.com", b"line.me", b"www.wikipedia.org"} & examples)
    print(category, count, "verified")


if __name__ == "__main__":
    verify("ads")
    verify("adult")

