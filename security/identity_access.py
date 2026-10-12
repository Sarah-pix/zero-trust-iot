from device_identity import ChallengeManager, sign_challenge
from zero_trust_policy import evaluate_access


def evaluate_authenticated_access(
    manager,
    device_id,
    challenge,
    response,
    secret_key,
    risk_score,
    requested_segment,
    allowed_segments,
    payload=None,
    last_verified=None,
    assessment_available=True,
):
    """Authenticate a challenge before asking the Zero Trust policy."""

    identity_verified = manager.verify(
    device_id=device_id,
    challenge=challenge,
    response=response,
    secret_key=secret_key,
    payload=payload,
)

    return evaluate_access(
        device_id=device_id,
        identity_verified=identity_verified,
        risk_score=risk_score,
        requested_segment=requested_segment,
        allowed_segments=allowed_segments,
        last_verified=last_verified,
        assessment_available=assessment_available,
    )


if __name__ == "__main__":
    import json

    manager = ChallengeManager()
    device_id = "iot-test-01"
    secret_key = b"A" * 32  # Test-only key; never use this in production.
    challenge = manager.issue(device_id)
    response = sign_challenge(device_id, challenge, secret_key)

    result = evaluate_authenticated_access(
        manager=manager,
        device_id=device_id,
        challenge=challenge,
        response=response,
        secret_key=secret_key,
        risk_score=10,
        requested_segment="seg-iot",
        allowed_segments=["seg-iot"],
    )
    print(json.dumps(result))
