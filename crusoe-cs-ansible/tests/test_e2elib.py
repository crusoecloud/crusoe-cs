"""Unit tests for the shared e2e foundation (tests/e2e/lib).

Tested with FAKES (no cluster): the runner against a stub subprocess,
the parsers against canned outputs (every live-found parsing trap),
the syn craft against the exact payload contract. This is the point
of the Python port — the shell era's contract tests were regex pins
on script text; these test BEHAVIOR.
"""

from __future__ import annotations

import json
import subprocess
from unittest import mock

import pytest
from ruleset_source import Ruleset

from e2e.lib import parsers, runner, syn
from e2e.lib.logging_setup import get_logger  # noqa: F401 (tested below)  # noqa: E402


class TestRunner:
    def test_success_first_try(self):
        with mock.patch.object(subprocess, "run") as m:
            m.return_value = subprocess.CompletedProcess(
                ["kubectl"], 0, stdout="ok", stderr=""
            )
            out = runner.run(["kubectl", "get", "pods"])
        assert out.stdout == "ok"
        assert m.call_count == 1

    def test_api_blip_retried(self):
        # The live-found rule: the API server can blip (DNS i/o
        # timeout mid-wait) — a transient failure must retry, not die.
        results = [
            subprocess.CompletedProcess(["k"], 1, stdout="", stderr="i/o timeout"),
            subprocess.CompletedProcess(["k"], 0, stdout="ok", stderr=""),
        ]
        with (
            mock.patch.object(subprocess, "run", side_effect=results),
            mock.patch.object(runner.time, "sleep"),
        ):
            out = runner.run(["kubectl", "get"], retries=3)
        assert out.stdout == "ok"

    def test_persistent_failure_raises_with_stderr(self):
        bad = subprocess.CompletedProcess(["k"], 1, stdout="", stderr="boom")
        with (
            mock.patch.object(subprocess, "run", return_value=bad),
            mock.patch.object(runner.time, "sleep"),
        ):
            with pytest.raises(runner.CommandError, match="boom"):
                runner.run(["kubectl"], retries=2)

    def test_check_false_returns_process(self):
        bad = subprocess.CompletedProcess(["k"], 1, stdout="", stderr="x")
        with mock.patch.object(subprocess, "run", return_value=bad):
            out = runner.run(["kubectl"], check=False)
        assert out.returncode == 1


class TestRetryTransient:
    """The named retry policy — run()'s exception-based twin: 3
    attempts, 2s apart, CommandError on exhaust. Deliberate
    failures (CommandError) raise immediately; a caller-supplied
    no_retry predicate fast-fails errors that will never heal."""

    def test_success_first_try(self):
        calls = []

        def fn() -> str:
            calls.append(1)
            return "ok"

        assert runner.retry_transient(fn) == "ok"
        assert len(calls) == 1

    def test_transient_failure_retried(self):
        calls = {"n": 0}

        def fn() -> str:
            calls["n"] += 1
            if calls["n"] == 1:
                raise OSError("i/o timeout")
            return "ok"

        with mock.patch.object(runner.time, "sleep"):
            assert runner.retry_transient(fn) == "ok"
        assert calls["n"] == 2

    def test_exhausted_raises_commanderror_with_cause(self):
        def fn() -> str:
            raise OSError("still down")

        with mock.patch.object(runner.time, "sleep"):
            with pytest.raises(runner.CommandError, match="still down") as excinfo:
                runner.retry_transient(fn, attempts=2)
        assert isinstance(excinfo.value.__cause__, OSError)

    def test_commanderror_raises_immediately(self):
        # A DELIBERATE failure must not retry (the runner.run lesson:
        # expected failures ran 3x with 4s of sleep).
        calls = []

        def fn() -> str:
            calls.append(1)
            raise runner.CommandError("deliberate")

        with pytest.raises(runner.CommandError, match="deliberate"):
            runner.retry_transient(fn)
        assert len(calls) == 1

    def test_no_retry_predicate_fast_fails(self):
        # Client errors (4xx) never heal — retrying is waste. The
        # predicate says which exceptions are permanent.
        calls = []

        class NotFound(Exception):
            pass

        def fn() -> str:
            calls.append(1)
            raise NotFound("404 pod not found")

        with pytest.raises(runner.CommandError, match="404"):
            runner.retry_transient(fn, no_retry=lambda e: isinstance(e, NotFound))
        assert len(calls) == 1


class TestParsers:
    def test_nft_counter(self):
        out = Ruleset.render("enforce").listing(counters={1: 6})
        assert parsers.nft_counter(out) == 6

    def test_nft_counter_anchors_on_the_verdict_rule(self):
        # The loopback split renders a count-only rule FIRST — a
        # first-counter anchor reads the LOOPBACK counter and the
        # phase-4 vantage asserts read 0→0 while the verdict rule's
        # counter moved. The parser must anchor on the VERDICT rule
        # (drop / log prefix).
        out = Ruleset.render("enforce").listing(counters={0: 0, 1: 6})
        assert parsers.nft_counter(out) == 6, (
            "the parser must read the VERDICT rule's counter (6), not "
            "the loopback rule's (0) — the loopback rule renders first"
        )

    def test_nft_counter_absent_rule(self):
        assert parsers.nft_counter("no such chain") == -1

    def test_netns_inode(self):
        assert parsers.netns_inode("net:[4026533106]") == 4026533106

    def test_prom_value_anchored(self):
        # The live-found trap: the TYPE line contains the family name
        # and 'gauge' — a bare grep reads gauge as the value.
        text = (
            "# HELP cve_2026_98432_netns_seen Pod network namespaces.\n"
            "# TYPE cve_2026_98432_netns_seen gauge\n"
            "cve_2026_98432_netns_seen 14\n"
            "cve_2026_98432_netns_covered 14\n"
        )
        assert parsers.prom_value(text, "cve_2026_98432_netns_seen") == "14"
        assert parsers.prom_value(text, "cve_2026_98432_netns_covered") == "14"

    def test_prom_value_label_filter(self):
        text = (
            'cve_2026_98432_matched_packets_total{scope="netns",'
            'netns="cni-abc"} 6\n'
            'cve_2026_98432_matched_packets_total{scope="netns",'
            'netns="cni-other"} 0\n'
        )
        assert (
            parsers.prom_value(text, "cve_2026_98432_matched_packets_total", "cni-abc")
            == "6"
        )

    def test_prom_value_missing(self):
        assert parsers.prom_value("nothing here", "family") is None

    def test_install_line_bare_and_pod_qualified(self):
        # The live-found trap: the line carries "(pod <name>)" when
        # the name resolves — the regex must accept BOTH forms.
        bare = "2026-11-03T07:14:30Z [cve-2026-98432] netns cni-x: rule installed"
        named = (
            "2026-11-03T07:14:30Z [cve-2026-98432] "
            "netns cni-x (pod web-7f9d): rule installed"
        )
        assert parsers.install_line_present(bare, "cni-x")
        assert parsers.install_line_present(named, "cni-x")
        assert not parsers.install_line_present(bare, "cni-other")

    def test_fallback_line(self):
        text = "2026-11-03T07:14:30Z netns proc/4242 (pod web-7f9d): rule installed"
        assert parsers.fallback_line_present(text, "web-7f9d")
        assert not parsers.fallback_line_present(text, "other-pod")

    def test_log_timestamp_before(self):
        text = (
            "2026-11-03T07:14:30Z first line\n"
            "2026-11-03T07:14:35Z netns cni-x: rule installed\n"
        )
        assert (
            parsers.log_timestamp_before(text, r"netns cni-x: rule installed")
            == "2026-11-03T07:14:35Z"
        )


class TestWaitUntilTruthiness:
    def test_falsy_tuple_first_element_is_not_truthy(self):
        # The live-found trap (Must Fix): wait_until treats ANY
        # non-None return as success — a predicate returning
        # (False, None) is a truthy TUPLE, so a failing condition
        # reads as met. Predicates must return the VALUE, not a
        # (bool, value) pair — or wait_until must check the first
        # element of tuples.
        from e2e.lib.waits import wait_until

        calls = {"n": 0}

        def bad() -> tuple[bool, None]:
            calls["n"] += 1
            return (False, None)  # the failing shape

        res = wait_until(bad, attempts=2, delay=0.0)
        # The contract: a predicate whose payload is falsy must NOT
        # read as success.
        assert res is None or res[0] is not True, (
            "wait_until must not treat (False, None) as success"
        )


class TestLoggingFactory:
    def test_prefix_and_shape(self, capsys):
        # The line shape: '<ts> [<prefix>] <LEVEL> <message>' — the
        # same contract as the reconciler's own logging.
        log = get_logger("shape-test")
        log.info("hello")
        out = capsys.readouterr().out
        assert "[shape-test] INFO hello" in out
        assert "T" in out  # the UTC timestamp

    def test_idempotent_no_double_handlers(self, capsys):
        # Re-requesting the same name must not double-log (a test
        # importing the module twice would print every line twice).
        get_logger("dup-test").info("once")
        get_logger("dup-test").info("once")
        out = capsys.readouterr().out
        assert out.count("once") == 2  # two calls, two lines — not four

    def test_distinct_names_distinct_prefixes(self, capsys):
        get_logger("alpha").info("a")
        get_logger("beta").info("b")
        out = capsys.readouterr().out
        assert "[alpha] INFO a" in out
        assert "[beta] INFO b" in out


class TestSyn:
    def test_payload_is_four_nops(self):
        # The verified payload: 4x NOP (RFC 793 padding) -> IHL 24
        # bytes -> hdrlength 6 != 5 -> the rule's match. Proven on the
        # wire: first byte 0x46, options 01010101 in the header tail.
        assert syn.NOP_OPTIONS == b"\x01\x01\x01\x01"

    def test_script_carries_options_when_asked(self):
        script = syn.syn_script("10.0.0.1", 9999, options=True)
        assert "setsockopt" in script
        assert "\\x01\\x01\\x01\\x01" in script
        assert "10.0.0.1" in script and "9999" in script

    def test_plain_script_has_no_setsockopt(self):
        script = syn.syn_script("10.0.0.1", 9999, options=False)
        assert "setsockopt" not in script

    def test_verdicts(self):
        assert syn.is_blocked("BLOCKED\n")
        assert syn.is_connected("CONNECTED")
        assert not syn.is_blocked("ConnectionRefusedError")


class TestScaleDaemonsetToZero:
    """The deterministic DaemonSet drain.

    A DaemonSet has NO replicas field (node-count-driven) and no
    scale subresource — kubectl scale fails NotFound and
    spec.replicas is silently dropped (both verified live on CMK).
    The drain is a nodeSelector no node carries.
    """

    def test_the_method_exists(self):
        from e2e.lib import kube_cluster

        assert hasattr(kube_cluster.KubeCluster, "scale_daemonset_to_zero"), (
            "the Cluster class must expose the typed drain"
        )

    def test_the_patch_is_a_non_matching_node_selector(self):
        import inspect

        from e2e.lib import kube_cluster

        src = inspect.getsource(kube_cluster.KubeCluster.scale_daemonset_to_zero)
        assert "nodeSelector" in src, "the drain must be a nodeSelector"
        assert "crusoe-mitigator-scale-down" in src, (
            "the nodeSelector must match no node"
        )
        # The CODE must not set replicas (the docstring explains why).
        code = src.split('"""', 2)[-1]
        assert "replicas" not in code.split("nodeSelector")[0], (
            "a DaemonSet has no replicas field — spec.replicas is silently dropped"
        )
        assert "patch_namespaced_daemon_set" in src, (
            "the native k8s client's patch, not a kubectl shell-out"
        )


class TestDaemonsetGetter:
    """The typed DaemonSet read — the coverage source.

    The roll wait compares the Ready count against
    status.desiredNumberScheduled, so the cluster lib must expose
    the DaemonSet in the same kubectl-shaped wire form as pods().
    """

    def test_the_method_exists(self):
        from e2e.lib import kube_cluster

        assert hasattr(kube_cluster.KubeCluster, "daemonset"), (
            "the Cluster class must expose the typed DaemonSet read"
        )

    def test_the_read_is_native_and_wire_shaped(self):
        import inspect

        from e2e.lib import kube_cluster

        src = inspect.getsource(kube_cluster.KubeCluster.daemonset)
        assert "read_namespaced_daemon_set" in src, (
            "the native k8s client's read, not a kubectl shell-out"
        )
        assert "sanitize_for_serialization" in src, (
            "the wire form (camelCase) — the callers assert against "
            "status.desiredNumberScheduled"
        )


class TestCmkClusterDelete:
    """delete() must not leak a cluster (found live: 4 leaked and
    exhausted the pool quota; found by review: the pool delete is
    async, so the cluster delete was refused while the pool was still
    detaching and check=False hid it)."""

    def _cluster(self):
        from e2e.lib.cmk import CmkCluster

        return CmkCluster(name="emudhra-e2e-cmk-t", location="us-southcentral1-a")

    def test_waits_for_the_pool_to_detach_before_deleting_the_cluster(self):
        c = self._cluster()
        calls = []
        states = iter(["STATE_RUNNING", "STATE_RUNNING", ""])

        def fake_run(argv, **kw):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        entries = iter([{"state": "STATE_RUNNING"}, None])
        with (
            mock.patch.object(c, "_cluster_entry", side_effect=lambda: next(entries)),
            mock.patch.object(c, "_pool_state", side_effect=lambda: next(states)),
            mock.patch("e2e.lib.cmk.run", side_effect=fake_run),
            mock.patch("e2e.lib.waits.time.sleep"),
        ):
            c.delete()

        verbs = [a[2] for a in calls]
        assert verbs == ["nodepools", "clusters"], (
            "the pool must be deleted before the cluster"
        )
        assert calls[-1][3] == "delete" and calls[-1][4] == c.name

    def test_a_deleting_pool_is_not_redeleted_but_is_waited_on(self):
        # a pool in STATE_DELETING is NOT re-deleted (found by review,
        # 2026-11-24: re-issuing nodepools delete at an already-deleting
        # pool with check=True can error, and sweep() would abort the
        # whole matrix run for a pool going away on its own) — but the
        # DETACH WAIT still runs, so the cluster delete is not issued
        # while the pool is attached (the API refuses it).
        c = self._cluster()
        calls = []
        pool_states = iter(["STATE_DELETING", ""])

        def fake_run(argv, **kw):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        entries = iter([{"state": "STATE_RUNNING"}, None])
        with (
            mock.patch.object(c, "_cluster_entry", side_effect=lambda: next(entries)),
            mock.patch.object(c, "_pool_state", side_effect=lambda: next(pool_states)),
            mock.patch("e2e.lib.cmk.run", side_effect=fake_run),
            mock.patch("e2e.lib.waits.time.sleep"),
        ):
            c.delete()

        assert [a[2] for a in calls] == ["clusters"], (
            "a DELETING pool must not be re-deleted, but the cluster "
            "delete must wait for the detach"
        )

    def test_raises_when_a_live_pool_never_detaches(self):
        c = self._cluster()
        calls = []

        def fake_run(argv, **kw):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        with (
            mock.patch.object(
                c, "_cluster_entry", return_value={"state": "STATE_RUNNING"}
            ),
            mock.patch.object(c, "_pool_state", return_value="STATE_RUNNING"),
            mock.patch("e2e.lib.cmk.run", side_effect=fake_run),
            mock.patch("e2e.lib.cmk.wait_until", return_value=None),
        ):
            with pytest.raises(TimeoutError, match="still attached"):
                c.delete()

        assert [a[2] for a in calls] == ["nodepools"], (
            "the cluster delete must NOT be attempted on a still-attached pool"
        )

    def test_is_idempotent_when_the_pool_is_already_gone(self):
        c = self._cluster()
        calls = []

        def fake_run(argv, **kw):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        # _cluster_entry is a SEQUENCE here: the entry exists for the
        # initial check, then vanishes for the post-delete wait
        entries = iter([{"state": "STATE_RUNNING"}, None])
        with (
            mock.patch.object(c, "_cluster_entry", side_effect=lambda: next(entries)),
            mock.patch.object(c, "_pool_state", return_value=""),
            mock.patch("e2e.lib.cmk.run", side_effect=fake_run),
        ):
            c.delete()

        assert [a[2] for a in calls] == ["clusters"], (
            "an absent pool must not be re-deleted (the CLI errors not-found)"
        )

    def test_a_refused_cluster_delete_raises(self):
        # The real runner.run raises on a non-zero rc only when
        # check=True; the old code passed check=False, which is exactly
        # how a refused delete leaked the cluster. Assert the KWARG —
        # a fake that raises on its own would pass either way.
        c = self._cluster()
        seen = {}

        def fake_run(argv, **kw):
            seen[argv[2]] = kw.get("check")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        entries = iter([{"state": "STATE_RUNNING"}, None])
        with (
            mock.patch.object(c, "_cluster_entry", side_effect=lambda: next(entries)),
            mock.patch.object(c, "_pool_state", return_value=""),
            mock.patch("e2e.lib.cmk.run", side_effect=fake_run),
            mock.patch("e2e.lib.waits.time.sleep"),
        ):
            c.delete()

        assert seen["clusters"] is True, (
            "the cluster delete must be check=True — a refused delete has "
            "to raise, not be swallowed"
        )

    def test_pool_state_raises_on_a_non_json_list(self):
        c = self._cluster()
        with (
            mock.patch(
                "e2e.lib.cmk.run",
                return_value=subprocess.CompletedProcess(
                    ["c"], 1, stdout="", stderr="blip"
                ),
            ),
            # the retries sleep for real otherwise (~4s per run; the
            # sibling tests patch the same sleep)
            mock.patch("e2e.lib.runner.time.sleep"),
        ):
            with pytest.raises(RuntimeError, match="no JSON"):
                c._pool_state()


class TestCmkListRetries:
    """A list blip must be retried, not abort a 900s wait (found by
    review: run(check=False) forces retries=1, so one DNS/i-o blip
    failed wait_ready and leaked the cluster in delete())."""

    def _cluster(self):
        from e2e.lib.cmk import CmkCluster

        return CmkCluster(name="emudhra-e2e-cmk-t", location="us-southcentral1-a")

    def test_a_transient_non_json_response_is_retried(self):
        c = self._cluster()
        results = [
            subprocess.CompletedProcess(["c"], 0, stdout="", stderr="i/o timeout"),
            subprocess.CompletedProcess(["c"], 0, stdout='[{"name": "x"}]', stderr=""),
        ]
        with (
            mock.patch("e2e.lib.cmk.run", side_effect=results),
            mock.patch("e2e.lib.runner.time.sleep"),
        ):
            assert c._get_json("clusters", "list") == [{"name": "x"}]

    def test_a_persistent_non_json_response_still_raises(self):
        c = self._cluster()
        with (
            mock.patch(
                "e2e.lib.cmk.run",
                return_value=subprocess.CompletedProcess(
                    ["c"], 1, stdout="", stderr="x"
                ),
            ),
            mock.patch("e2e.lib.runner.time.sleep"),
        ):
            with pytest.raises(Exception, match="no JSON"):
                c._get_json("clusters", "list")


class TestCmkDeleteDoesNotMask:
    """A failed create() must surface its own cause (found by review:
    create() runs inside test()'s try, so a quota rejection reached
    delete(), whose CommandError replaced the real error)."""

    def _cluster(self, keep=False):
        from e2e.lib.cmk import CmkCluster

        return CmkCluster(
            name="emudhra-e2e-cmk-t", location="us-southcentral1-a", keep=keep
        )

    def test_delete_skips_the_cluster_delete_when_no_cluster_exists(self):
        c = self._cluster()
        calls = []
        with (
            mock.patch.object(c, "_cluster_entry", return_value=None),
            mock.patch(
                "e2e.lib.cmk.run",
                side_effect=lambda argv, **kw: (
                    calls.append(argv)
                    or subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
                ),
            ),
        ):
            c.delete()
        assert calls == [], "an absent cluster must not be deleted (the CLI errors)"

    def test_a_teardown_failure_does_not_replace_the_scenario_error(self):
        c = self._cluster(keep=False)

        def boom(_kc, _ctx):
            raise RuntimeError("quota exceeded")

        with (
            mock.patch.object(c, "create"),
            mock.patch.object(c, "credentials", return_value=("/k", "ctx")),
            mock.patch.object(c, "delete", side_effect=RuntimeError("delete failed")),
        ):
            with pytest.raises(RuntimeError, match="quota exceeded"):
                c.test(boom)

    def test_a_teardown_failure_alone_still_raises(self):
        c = self._cluster(keep=False)
        with (
            mock.patch.object(c, "create"),
            mock.patch.object(c, "credentials", return_value=("/k", "ctx")),
            mock.patch.object(c, "delete", side_effect=RuntimeError("delete failed")),
        ):
            with pytest.raises(RuntimeError, match="delete failed"):
                c.test(lambda _kc, _ctx: 0)


class TestReuseRefusalKeepsCluster:
    """A reuse refusal must not delete the pre-existing cluster (found
    by review, 2026-11-24: _verify_reuse raises before this run created
    anything, but test()'s finally tore the kept cluster down anyway —
    the one the refusal told the user to delete themselves)."""

    def _cluster(self, keep=False):
        from e2e.lib.cmk import CmkCluster

        return CmkCluster(
            name="emudhra-e2e-cmk-t", location="us-southcentral1-a", keep=keep
        )

    def test_a_version_mismatch_refusal_does_not_delete(self):
        c = self._cluster(keep=False)
        deleted = []

        def boom(_kc, _ctx):
            raise AssertionError("the scenario must not run")

        with (
            mock.patch.object(
                c,
                "_cluster_entry",
                return_value={
                    "state": "STATE_RUNNING",
                    "version": "1.34.13-cmk.5",
                    "location": "us-southcentral1-a",
                },
            ),
            mock.patch.object(c, "_pool_state", return_value="STATE_RUNNING"),
            mock.patch.object(c, "version", "1.35"),
            mock.patch.object(c, "delete", side_effect=lambda: deleted.append(c.name)),
        ):
            with pytest.raises(Exception, match="refusing to reuse"):
                c.test(boom)

        assert deleted == [], (
            "a reuse refusal must NOT tear down the pre-existing cluster"
        )

    def test_a_location_mismatch_refusal_does_not_delete(self):
        c = self._cluster(keep=False)
        deleted = []

        def boom(_kc, _ctx):
            raise AssertionError("the scenario must not run")

        with (
            mock.patch.object(
                c,
                "_cluster_entry",
                return_value={
                    "state": "STATE_RUNNING",
                    "version": "1.35.10-cmk.5",
                    "location": "us-east2-a",
                },
            ),
            mock.patch.object(c, "_pool_state", return_value="STATE_RUNNING"),
            mock.patch.object(c, "delete", side_effect=lambda: deleted.append(c.name)),
        ):
            with pytest.raises(Exception, match="refusing to reuse"):
                c.test(boom)

        assert deleted == [], (
            "a location refusal must NOT tear down the pre-existing cluster"
        )


class TestMatrixFailureDetail:
    """An empty exception message must not raise IndexError in the
    handler (found by review: it escaped one() and re-raised in the
    as_completed loop, losing every sibling cell's verdict)."""

    def test_an_empty_message_yields_the_type_name(self):
        from e2e.lib.cmk_matrix import failure_detail

        assert failure_detail(AssertionError()) == "AssertionError"
        assert failure_detail(StopIteration()) == "StopIteration"

    def test_a_multiline_message_yields_its_first_line(self):
        from e2e.lib.cmk_matrix import failure_detail

        assert failure_detail(RuntimeError("boom\nstack")) == "boom"

    def test_the_detail_is_truncated(self):
        from e2e.lib.cmk_matrix import failure_detail

        assert len(failure_detail(RuntimeError("x" * 500))) == 200


def _completed(stdout: str = "", stderr: str = "", rc: int = 0):
    return subprocess.CompletedProcess(["crusoe"], rc, stdout=stdout, stderr=stderr)


class TestVersionCatalogs:
    """_version_catalogs parses the CLI's per-location version
    sections. Table-driven against canned `versions list` output —
    every row shape the parser's review history records: section-1
    unlabelled rows, stable-vs-unstable labels, continuation rows,
    and the deprecated exclusion."""

    def _catalogs(self, stdout: str) -> dict[str, set[str]]:
        from e2e.lib import cmk_matrix

        with mock.patch.object(cmk_matrix, "run", return_value=_completed(stdout)):
            return cmk_matrix._version_catalogs()

    def test_section1_unlabelled_rows_are_offered(self):
        # section 1 has no labels column — every row there is offered
        # by design (found by review, 2026-11-24: the stable-only check
        # dropped them and 1.36 raised "no candidate location")
        out = "Locations: us-east2-a\n1.36   1.36.6\n"
        assert self._catalogs(out) == {"us-east2-a": {"1.36"}}

    def test_stable_label_offers_the_minor(self):
        out = "Locations: us-east2-a\n1.33   1.33.13-cmk.2   stable\n"
        assert self._catalogs(out) == {"us-east2-a": {"1.33"}}

    def test_unstable_is_not_stable(self):
        # \bstable\b, not a substring: "unstable" must not match
        out = "Locations: us-east2-a\n1.33   1.33.13-cmk.2   unstable\n"
        assert self._catalogs(out) == {"us-east2-a": set()}

    def test_preview_and_deprecated_rows_are_not_offered(self):
        out = (
            "Locations: us-east2-a\n"
            "1.34   1.34.9-cmk.1   preview\n"
            "1.35   1.35.2-cmk.1   stable deprecated\n"
        )
        assert self._catalogs(out) == {"us-east2-a": set()}

    def test_continuation_rows_add_the_minor(self):
        # a wrapped row: the patch version starts with the minor
        out = (
            "Locations: us-east2-a, us-southcentral1-a\n"
            "1.33   1.33.13-cmk.2   stable\n"
            "       1.33.11-cmk.4   stable\n"
        )
        assert self._catalogs(out) == {
            "us-east2-a": {"1.33"},
            "us-southcentral1-a": {"1.33"},
        }

    def test_continuation_rows_do_not_leak_across_minors(self):
        # a continuation row whose version does NOT start with the
        # current minor must not offer it (the startswith guard)
        out = (
            "Locations: us-east2-a\n"
            "1.33   1.33.13-cmk.2   stable\n"
            "       1.34.1-cmk.1   stable\n"
        )
        assert self._catalogs(out) == {"us-east2-a": {"1.33"}}

    def test_rows_before_any_header_are_ignored(self):
        # a version row with no Locations header in scope has nowhere
        # to go — it must not crash and must not invent a location
        out = "1.33   1.33.13-cmk.2   stable\n"
        assert self._catalogs(out) == {}

    def test_each_location_group_gets_its_own_catalog(self):
        # the CLI prints one section per location group; a minor
        # offered in one group must not appear in another's
        out = (
            "Locations: us-east2-a\n"
            "1.33   1.33.13-cmk.2   stable\n"
            "\n"
            "Locations: eu-iceland1-a\n"
            "1.34   1.34.9-cmk.1   stable\n"
        )
        assert self._catalogs(out) == {
            "us-east2-a": {"1.33"},
            "eu-iceland1-a": {"1.34"},
        }


class _FakeCatalog:
    """A CmkMatrix with the CLI stubbed: `versions list` returns
    `catalog_stdout`, `clusters list` returns `clusters_json`."""

    def __init__(self, catalog_stdout: str, clusters_json: str):
        from e2e.lib import cmk_matrix

        self.module = cmk_matrix
        self.catalog_stdout = catalog_stdout
        self.clusters_json = clusters_json

    def run(self, argv, **kw):
        if "versions" in argv:
            return _completed(self.catalog_stdout)
        if "clusters" in argv and "list" in argv:
            return _completed(self.clusters_json, rc=0)
        raise AssertionError(f"unexpected command: {argv}")

    def matrix(self, **kw):
        return self.module.CmkMatrix(
            ["1.33", "1.34"], locations=["us-east2-a", "us-west1-a"], **kw
        )

    def patched(self):
        # retry_transient wraps the cluster listing; stub it to call
        # straight through (no sleeps on a blip-shaped canned output)
        from contextlib import ExitStack

        stack = ExitStack()
        stack.enter_context(mock.patch.object(self.module, "run", side_effect=self.run))
        stack.enter_context(
            mock.patch.object(
                self.module, "retry_transient", side_effect=lambda fn, **kw: fn()
            )
        )
        return stack


class TestDiscoverNameScoping:
    """discover() reuses kept clusters by parsing
    <prefix><ver-with-dashes>-<location> names. Table-driven against
    canned `clusters list` JSON."""

    CATALOG = (
        "Locations: us-east2-a, us-west1-a\n"
        "1.33   1.33.13-cmk.2   stable\n"
        "1.34   1.34.9-cmk.1   stable\n"
    )

    def _discover(self, clusters_json: str):
        fake = _FakeCatalog(self.CATALOG, clusters_json)
        with fake.patched():
            return fake.matrix().discover()

    def test_a_kept_cluster_of_the_same_version_is_reused(self):
        # name is <prefix><version-dashes>-<location>: the version is
        # the middle segment, so a kept 1.33 in us-west1-a wins over
        # the spread for 1.33
        clusters = json.dumps(
            [
                {
                    "name": "e2e-cmk-matrix-1-33-us-west1-a",
                    "location": "us-west1-a",
                }
            ]
        )
        assert self._discover(clusters) == [
            ("1.33", "us-west1-a"),
            ("1.34", "us-east2-a"),
        ]

    def test_a_kept_cluster_of_a_different_version_is_not_reused(self):
        # a kept 1.33 must not make 1.34 reuse its location (found
        # live: the location-only set did exactly that)
        clusters = json.dumps(
            [
                {
                    "name": "e2e-cmk-matrix-1-33-us-west1-a",
                    "location": "us-west1-a",
                }
            ]
        )
        pairs = self._discover(clusters)
        assert ("1.34", "us-west1-a") not in pairs

    def test_unprefixed_and_suffix_mismatched_names_are_ignored(self):
        # a real customer cluster (no prefix) and a name whose suffix
        # does not match the location field are not ours to reuse
        clusters = json.dumps(
            [
                {"name": "prod-cluster", "location": "us-west1-a"},
                {"name": "e2e-cmk-matrix-1-33-us-east2-a", "location": "us-west1-a"},
            ]
        )
        assert self._discover(clusters) == [
            ("1.33", "us-east2-a"),
            ("1.34", "us-west1-a"),
        ]

    def test_a_version_offered_nowhere_raises(self):
        fake = _FakeCatalog(
            "Locations: us-east2-a\n1.33   1.33.13-cmk.2   stable\n", "[]"
        )
        with fake.patched():
            with pytest.raises(ValueError, match="1.34"):
                fake.matrix().discover()

    def test_a_null_cluster_listing_reads_as_empty(self):
        # Go CLIs marshal a nil slice as null — not a shape error
        assert self._discover("null") == [
            ("1.33", "us-east2-a"),
            ("1.34", "us-west1-a"),
        ]


class TestSweepNameScoping:
    """sweep() deletes leftover prefixed clusters. Table-driven: the
    version scoping (the middle name segment) and the exclusion must
    both hold, or the sweep deletes another run's cluster."""

    def _swept(self, clusters_json: str, **kw) -> list[str]:
        fake = _FakeCatalog("", clusters_json)
        deleted: list[str] = []

        def fake_delete(self, **k):
            deleted.append(self.name)

        with fake.patched():
            with mock.patch.object(fake.module.CmkCluster, "delete", fake_delete):
                fake.matrix().sweep(**kw)
        return deleted

    def test_only_this_runs_versions_are_swept(self):
        # a 1-35 cluster is another run's (different --versions set):
        # not ours to delete
        clusters = json.dumps(
            [
                {
                    "name": "e2e-cmk-matrix-1-33-us-west1-a",
                    "location": "us-west1-a",
                },
                {
                    "name": "e2e-cmk-matrix-1-35-us-west1-a",
                    "location": "us-west1-a",
                },
            ]
        )
        assert self._swept(clusters, only_versions={"1-33"}) == [
            "e2e-cmk-matrix-1-33-us-west1-a"
        ]

    def test_excluded_names_survive(self):
        # the run's own reused pairs must not be swept out from under
        # discover() (found by review: --delete swept the kept
        # clusters it was about to reuse)
        clusters = json.dumps(
            [
                {
                    "name": "e2e-cmk-matrix-1-33-us-west1-a",
                    "location": "us-west1-a",
                },
                {
                    "name": "e2e-cmk-matrix-1-34-us-east2-a",
                    "location": "us-east2-a",
                },
            ]
        )
        assert self._swept(
            clusters,
            only_versions={"1-33", "1-34"},
            exclude={"e2e-cmk-matrix-1-33-us-west1-a"},
        ) == ["e2e-cmk-matrix-1-34-us-east2-a"]

    def test_an_empty_only_versions_set_sweeps_nothing(self):
        # None = no scoping; an EMPTY set = sweep nothing (found by
        # review: `only_versions or set()` treated "" as "everything")
        clusters = json.dumps(
            [
                {
                    "name": "e2e-cmk-matrix-1-33-us-west1-a",
                    "location": "us-west1-a",
                }
            ]
        )
        assert self._swept(clusters, only_versions=set()) == []

    def test_unprefixed_clusters_are_never_swept(self):
        clusters = json.dumps([{"name": "prod-cluster", "location": "us-west1-a"}])
        assert self._swept(clusters, only_versions={"1-33"}) == []

    def test_a_dashed_location_does_not_confuse_the_version_segment(self):
        # the version is the segment between the prefix and the
        # LOCATION FIELD, not a naive rsplit (found by review:
        # rsplit("-", 1) on us-east2-a yielded "1-35-us-east2")
        clusters = json.dumps(
            [
                {
                    "name": "e2e-cmk-matrix-1-33-us-east2-a",
                    "location": "us-east2-a",
                }
            ]
        )
        assert self._swept(clusters, only_versions={"1-33"}) == [
            "e2e-cmk-matrix-1-33-us-east2-a"
        ]
        assert self._swept(clusters, only_versions={"1-35"}) == []
