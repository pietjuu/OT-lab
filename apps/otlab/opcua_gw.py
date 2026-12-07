"""
opcua-gw: OPC UA gateway (Level 2).

Polls the PLC over Modbus/TCP and republishes the plant data as an OPC UA
address space for Level 3 systems (the historian). This is the classic
"protocol break": the historian never talks to the PLC directly.

Unlike Modbus, OPC UA HAS security built in - but it is often left off.

    OPCUA_SECURITY=none       (default) SecurityPolicy None, anonymous access:
                              everything travels in clear text.
    OPCUA_SECURITY=encrypt    Basic256Sha256 Sign&Encrypt only, user name +
                              password required (OPCUA_USERS), self-signed
                              server certificate generated on first start.

The gateway is read-only: no OPC UA client can write back into the PLC.
"""

from __future__ import annotations

import asyncio
import logging
import socket
from pathlib import Path

from asyncua import Server, ua
from asyncua.crypto.cert_gen import setup_self_signed_certificate
from asyncua.crypto.permission_rules import User, UserRole
from cryptography.x509.oid import ExtendedKeyUsageOID

from . import tags as T
from .common import env_float, env_int, env_list, env_str, setup_logging
from .modbus import ModbusClient

log = setup_logging("opcua-gw")
for noisy in ("asyncua", "asyncua.server", "asyncua.common", "asyncua.uaprotocol"):
    logging.getLogger(noisy).setLevel(logging.WARNING)

NAMESPACE = "urn:otlab:water-plant"


class PasswordUserManager:
    """Accept only the user names / passwords listed in OPCUA_USERS (user:password,...)."""

    def __init__(self, users: dict[str, str]) -> None:
        self.users = users

    def get_user(self, iserver, username=None, password=None, certificate=None):
        if username and self.users.get(username) == password:
            log.info("OPC UA session authenticated as %r", username)
            return User(role=UserRole.User, name=username)
        log.warning("OPC UA authentication failed for user %r", username)
        return None


def variant_type(tag: T.Tag) -> ua.VariantType:
    return {"bool": ua.VariantType.Boolean, "int": ua.VariantType.UInt16}.get(tag.kind, ua.VariantType.Double)


async def build_server() -> tuple[Server, dict]:
    security = env_str("OPCUA_SECURITY", "none").lower()
    users = dict(u.split(":", 1) for u in env_list("OPCUA_USERS", "historian:historian") if ":" in u)
    port = env_int("OPCUA_PORT", 4840)
    hostname = env_str("OPCUA_HOSTNAME", socket.gethostname())

    server = Server(user_manager=PasswordUserManager(users) if security == "encrypt" else None)
    await server.init()
    server.set_endpoint(f"opc.tcp://0.0.0.0:{port}/otlab/")
    server.set_server_name("OT-Lab OPC UA Gateway")
    await server.set_application_uri("urn:otlab:opcua-gw")

    if security == "encrypt":
        pki = Path(env_str("OPCUA_PKI_DIR", "/var/lib/otlab/pki"))
        pki.mkdir(parents=True, exist_ok=True)
        key, cert = pki / "server_key.pem", pki / "server_cert.der"
        await setup_self_signed_certificate(
            key, cert, "urn:otlab:opcua-gw", hostname,
            [ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH],
            {"countryName": "BE", "organizationName": "OT-Lab", "commonName": "opcua-gw"})
        await server.load_certificate(str(cert))
        await server.load_private_key(str(key))
        server.set_security_policy([ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt])
        server.set_identity_tokens([ua.UserNameIdentityToken])
        log.info("security: Basic256Sha256 Sign&Encrypt, user name + password required (%d users)", len(users))
    else:
        server.set_security_policy([ua.SecurityPolicyType.NoSecurity])
        server.set_identity_tokens([ua.AnonymousIdentityToken, ua.UserNameIdentityToken])
        log.warning("security: NONE - anonymous, unencrypted (set OPCUA_SECURITY=encrypt to harden)")

    idx = await server.register_namespace(NAMESPACE)
    plant = await server.nodes.objects.add_object(idx, "WaterPlant")
    folders = {}
    nodes = {}
    for tag in T.PLC_TAGS:
        if tag.group not in folders:
            folders[tag.group] = await plant.add_folder(idx, tag.group)
        initial = False if tag.kind == "bool" else (0 if tag.kind == "int" else 0.0)
        node = await folders[tag.group].add_variable(
            ua.NodeId(f"WaterPlant.{tag.group}.{tag.name}", idx), tag.name,
            ua.Variant(initial, variant_type(tag)))
        await node.write_attribute(ua.AttributeIds.Description,
                                   ua.DataValue(ua.Variant(ua.LocalizedText(f"{tag.description} {tag.unit}".strip()))))
        nodes[tag.name] = node                  # read-only: set_writable() is never called
    for extra, vtype, initial in (("ProgramCrc", ua.VariantType.String, ""),
                                  ("PlantStateText", ua.VariantType.String, ""),
                                  ("PlcCommOk", ua.VariantType.Boolean, False)):
        nodes[extra] = await folders["PLC" if extra != "PlantStateText" else "Plant"].add_variable(
            ua.NodeId(f"WaterPlant.{extra}", idx), extra, ua.Variant(initial, vtype))
    return server, nodes


async def poll_loop(nodes: dict) -> None:
    plc = ModbusClient(env_str("PLC_HOST", "10.10.1.10"), env_int("PLC_PORT", 502), timeout=2.0)
    period = env_float("OPCUA_POLL_S", 2.0)
    loop = asyncio.get_running_loop()
    was_ok = None
    while True:
        try:
            values = await loop.run_in_executor(None, T.read_plc_snapshot, plc)
            for tag in T.PLC_TAGS:
                await nodes[tag.name].write_value(ua.Variant(values[tag.name], variant_type(tag)))
            await nodes["ProgramCrc"].write_value(values["ProgramCrc"])
            await nodes["PlantStateText"].write_value(values["PlantStateText"])
            ok = True
        except Exception as exc:  # noqa: BLE001 - keep serving last values with bad status
            ok = False
            if was_ok is not False:
                log.error("PLC poll failed: %s", exc)
        await nodes["PlcCommOk"].write_value(ok)
        if ok and was_ok is not True:
            log.info("polling PLC %s:%d every %.1f s", plc.host, plc.port, period)
        was_ok = ok
        await asyncio.sleep(period)


async def main_async() -> None:
    server, nodes = await build_server()
    async with server:
        log.info("OPC UA server on opc.tcp://0.0.0.0:%d/otlab/ (namespace %s)", env_int("OPCUA_PORT", 4840), NAMESPACE)
        await poll_loop(nodes)


def main() -> None:
    asyncio.run(main_async())


if __name__ == "__main__":
    main()
