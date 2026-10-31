"""
Tests for the EICAR known-test-file registry.
"""
import pytest

from ioc_enricher.core.eicar import is_known_test_file, known_test_file_family


class TestEicarRegistry:

    @pytest.mark.parametrize("value", [
        "44d88612fea8a8f36de82e1278abb02f",
        "44D88612FEA8A8F36DE82E1278ABB02F",
        "  44d88612fea8a8f36de82e1278abb02f  ",
        "3395856ce81f2b7382dee72602f798b642f14140",
        "3395856CE81F2B7382DEE72602F798B642F14140",
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        "275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F",
    ])
    def test_known_eicar_recognised(self, value):
        assert is_known_test_file(value) is True
        assert known_test_file_family(value) == "EICAR"

    @pytest.mark.parametrize("value", [
        None,
        "",
        "   ",
        "deadbeef" * 8,
        "a" * 64,
        "not-a-hash",
        "8.8.8.8",
        12345,  # non-string
    ])
    def test_non_eicar_not_recognised(self, value):
        assert is_known_test_file(value) is False
        assert known_test_file_family(value) is None
