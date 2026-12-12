"""Host GPU facts come from injected stat results and commands; nothing here touches /dev."""

from __future__ import annotations

import stat

from stackhull.core.gpu import NVIDIA_HOOK, GpuFacts, detect_gpu_facts
from stackhull.net.preflight import gpu_result

CHR = stat.S_IFCHR | 0o660
REG = stat.S_IFREG | 0o644


class FakeHost:
    def __init__(self, nodes=(), tools=(), smi=None):
        self.nodes, self.tools, self.smi = list(nodes), set(tools), smi
        self.ran = []

    def dri_nodes(self):
        return self.nodes

    def which(self, name):
        return f"/usr/bin/{name}" if name in self.tools else None

    def run(self, argv, timeout):
        self.ran.append((argv, timeout))
        return self.smi


def test_gids_are_read_from_stat_sorted_and_deduplicated():
    host = FakeHost([("renderD128", CHR, 105), ("card0", CHR, 44), ("card1", CHR, 44), ("by-path", REG, 7)])
    f = detect_gpu_facts(host)
    assert f.dri_gids == (44, 105) and f.dri_render and not f.dri_root_only
    assert f.dri_nodes == ("card0", "card1", "renderD128")  # the regular file is not a device


def test_root_only_nodes_give_no_gid_and_a_doctor_warning():
    f = detect_gpu_facts(FakeHost([("renderD128", CHR, 0)]))
    assert f.dri_gids == () and f.dri_root_only
    res = gpu_result("dri", f)
    assert res.status == "warn" and "udev" in res.hint


def test_no_dri_directory_is_a_fail_with_a_hint():
    res = gpu_result("dri", detect_gpu_facts(FakeHost()))
    assert res.status == "fail" and res.hint
    assert gpu_result("dri", detect_gpu_facts(FakeHost([("card0", CHR, 44)]))).status == "fail"  # no renderD node


def test_nvidia_smi_missing_nonzero_or_timing_out_is_not_available():
    for smi in (None, (1, "GPU 0: x"), (0, "No devices")):
        f = detect_gpu_facts(FakeHost(tools={NVIDIA_HOOK, "nvidia-smi"}, smi=smi))
        assert not f.nvidia_available and f.nvidia_gpus == 0
    assert not detect_gpu_facts(FakeHost(tools={NVIDIA_HOOK})).nvidia_available  # nvidia-smi not installed
    res = gpu_result("nvidia", detect_gpu_facts(FakeHost(tools={NVIDIA_HOOK, "nvidia-smi"}, smi=None)))
    assert res.status == "fail" and "nvidia-smi" in res.summary


def test_hook_and_a_listed_gpu_make_nvidia_available_with_a_five_second_timeout():
    host = FakeHost(tools={NVIDIA_HOOK, "nvidia-smi"}, smi=(0, "GPU 0: Synthetic (UUID: GPU-x)\n"))
    f = detect_gpu_facts(host, docker_runtimes=["runc"])
    assert f.nvidia_available and f.nvidia_gpus == 1 and f.nvidia_runtime is False
    assert host.ran == [(["nvidia-smi", "-L"], 5.0)]
    assert gpu_result("nvidia", f).status == "ok"  # a missing registered runtime is reported, not required


def test_the_toolkit_hook_is_required_even_when_nvidia_smi_works():
    res = gpu_result("nvidia", GpuFacts(nvidia_hook=False, nvidia_gpus=2))
    assert res.status == "fail" and NVIDIA_HOOK in res.summary
