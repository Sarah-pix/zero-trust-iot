"""Certificate-to-device identity validation for mTLS."""

IDENTITY_URI_PREFIX = "urn:iot:device:"


def device_id_from_peer_certificate(peer_cert, registered_devices):
    """Return a registered device ID from exactly one URI SAN, or None.

    The caller must obtain peer_cert from a successfully verified TLS
    connection. This function validates identity; it does not verify
    certificate trust or TLS itself.
    """
    if not isinstance(peer_cert, dict):
        return None

    uri_names = [
        value
        for kind, value in peer_cert.get("subjectAltName", ())
        if kind == "URI"
    ]

    # This project's certificate profile uses exactly one URI SAN.
    if len(uri_names) != 1:
        return None

    uri = uri_names[0]
    if not isinstance(uri, str) or not uri.startswith(IDENTITY_URI_PREFIX):
        return None

    device_id = uri[len(IDENTITY_URI_PREFIX):]

    if (
        not device_id
        or any(ch.isspace() for ch in device_id)
        or device_id not in registered_devices
    ):
        return None

    return device_id


def certificate_matches_device(
    peer_cert, telemetry_device_id, registered_devices
):
    """Return True only when the certificate and requested device agree."""
    certificate_device_id = device_id_from_peer_certificate(
        peer_cert, registered_devices
    )
    return (
        certificate_device_id is not None
        and certificate_device_id == telemetry_device_id
    )
