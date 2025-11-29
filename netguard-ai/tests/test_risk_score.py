import asyncio
import pytest

from api import main as api_main

@pytest.mark.asyncio
async def test_risk_score_composite_monotonic():
    # Backup real globals
    orig_packet = api_main.packet_analyzer
    orig_threat = api_main.threat_intel
    orig_behavior = api_main.behavior_analyzer

    class MockComp:
        def __init__(self, score):
            self._score = score
        async def get_risk_score(self):
            return self._score

    try:
        api_main.packet_analyzer = MockComp(0.5)
        api_main.threat_intel = MockComp(0.5)
        api_main.behavior_analyzer = MockComp(0.5)

        res = await api_main.get_risk_score()
        assert isinstance(res, dict)
        assert res['components']['packet_anomalies'] == 0.5
        assert res['components']['threat_intelligence'] == 0.5
        assert res['components']['behavior_analysis'] == 0.5
        # composite = 0.5*0.4 + 0.5*0.4 + 0.5*0.2 = 0.5
        assert abs(res['composite_score'] - 0.5) < 1e-6
    finally:
        api_main.packet_analyzer = orig_packet
        api_main.threat_intel = orig_threat
        api_main.behavior_analyzer = orig_behavior
