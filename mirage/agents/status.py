"""Internal status projection; no HTTP exposure or authorization."""
def snapshot(coordinator):
    results = coordinator.results()
    return tuple({
        "incident": incident,
        "context": result.context_id,
        "version": result.version,
        "recommendation": result.advice.recommendation.value,
        "confidence": result.advice.confidence.value,
        "source": result.advice.source.value,
    } for incident, result in sorted(results.items()))
