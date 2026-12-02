"""Tiny test harness for L2/L3 tests. NOT a runner: the test drives time and
event order by hand. Only this test code advances the VirtualClock."""
from qerb.clock import ModeledSource
from qerb.containers import ContainerRegistry, dispatch
from tests.helpers import PatternSource, make_router, run


class World:
    def __init__(self, policy, *, source=None, **router_kw):
        self.router, self.clock, self.local = make_router(**router_kw)
        self.registry = ContainerRegistry()
        self.policy = policy
        self.source = source if source is not None else ModeledSource(PatternSource("mock"))

    def at(self, t):
        self.clock.advance(t - self.clock.now())

    def go(self, requests):
        return run(dispatch(self.registry, self.router, requests, self.source, self.local))

    def boot(self, cid, t):
        self.at(t)
        self.registry.add_container(cid, t)
        return self.go(self.policy.on_boot(self.registry, cid, t))

    def clone(self, parent, child, t):
        self.at(t)
        self.registry.clone(parent, child, t)
        return self.go(self.policy.on_clone(self.registry, parent, child, t))

    def tick(self, t):
        self.at(t)
        return self.go(self.policy.on_tick(self.registry, t))

    def conns(self, cid, total, t):
        self.at(t)
        self.registry.record_connections(cid, total, t)
        return self.go(self.policy.on_connections(self.registry, cid, total, t))
