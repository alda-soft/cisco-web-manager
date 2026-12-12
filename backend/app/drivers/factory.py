from app.core.security import decrypt_secret
from app.drivers.base import BaseCiscoDriver, DeviceCredentials
from app.drivers.mock_driver import MockCiscoDriver
from app.drivers.netmiko_driver import NetmikoCiscoDriver, validate_device_type
from app.models.device import CredentialProfile, Device


def resolve_device_credentials(
    device: Device | None = None,
    *,
    profile: CredentialProfile | None = None,
    host: str = "",
    port: int = 22,
    device_type: str = "cisco_ios",
    legacy_ssh: bool = False,
    custom_username: str = "",
    custom_password: str = "",
    custom_enable_secret: str = "",
) -> DeviceCredentials:
    if device is not None:
        host = device.ip_address
        port = device.ssh_port
        device_type = device.device_type
        legacy_ssh = device.legacy_ssh
        if device.credential_profile is not None:
            username = device.credential_profile.username
            password = decrypt_secret(device.credential_profile.encrypted_password)
            enable_secret = (
                decrypt_secret(device.credential_profile.encrypted_enable_secret)
                if device.credential_profile.encrypted_enable_secret
                else ""
            )
        else:
            username = device.custom_username
            password = (
                decrypt_secret(device.encrypted_custom_password) if device.encrypted_custom_password else ""
            )
            enable_secret = (
                decrypt_secret(device.encrypted_custom_enable_secret)
                if device.encrypted_custom_enable_secret
                else ""
            )
    elif profile is not None:
        username = profile.username
        password = decrypt_secret(profile.encrypted_password)
        enable_secret = (
            decrypt_secret(profile.encrypted_enable_secret) if profile.encrypted_enable_secret else ""
        )
    else:
        username = custom_username
        password = custom_password
        enable_secret = custom_enable_secret

    return DeviceCredentials(
        host=host,
        port=port,
        device_type=device_type,
        username=username,
        password=password,
        enable_secret=enable_secret,
        legacy_ssh=legacy_ssh,
    )


def get_driver_for_device(device: Device) -> BaseCiscoDriver:
    creds = resolve_device_credentials(device=device)
    if device.driver_mode == "mock":
        return MockCiscoDriver(
            creds,
            hostname=device.hostname,
            model=device.model,
            ios_version=device.ios_version,
        )
    return NetmikoCiscoDriver(creds)


def get_driver_for_test(
    driver_mode: str,
    creds: DeviceCredentials,
    hostname: str = "TEST-DEVICE",
) -> BaseCiscoDriver:
    if driver_mode == "mock":
        return MockCiscoDriver(creds, hostname=hostname)
    validate_device_type(creds.device_type)  # ValueError for telnet/unknown types
    return NetmikoCiscoDriver(creds)
