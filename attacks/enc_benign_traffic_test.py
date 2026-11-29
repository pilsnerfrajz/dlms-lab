import socket
import time
from gurux_dlms import GXReplyData
from gurux_dlms.enums import Authentication, InterfaceType, Security
from gurux_dlms.objects import GXDLMSClock, GXDLMSData, GXDLMSImageTransfer
from gurux_dlms.secure import GXDLMSSecureClient

client = GXDLMSSecureClient(
    useLogicalNameReferencing=True,
    clientAddress=1,
    serverAddress=1,
    forAuthentication=Authentication.HIGH_GMAC,
    interfaceType=InterfaceType.WRAPPER,
)
client.ciphering.security = Security.AUTHENTICATION_ENCRYPTION
client.ciphering.systemTitle = b"ABCDEFGH"
client.ciphering.blockCipherKey = bytes.fromhex("000102030405060708090A0B0C0D0E0F")
client.ciphering.authenticationKey = bytes.fromhex("D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF")
client.ciphering.invocationCounter = int(time.time())

def send_frames(sock, frames):
    if isinstance(frames, (bytes, bytearray)):
        frames = [frames]
    flat = [f for item in frames for f in (item if isinstance(item, list) else [item])]
    reply = GXReplyData()
    for frame in flat:
        print(f"TX ({len(frame)}B): {frame.hex(' ')}")
        sock.sendall(frame)
        try:
            data = sock.recv(4096)
            client.getData(data, reply)
        except (TimeoutError, ValueError):
            pass
    return reply

with socket.create_connection(("meter", 4059), timeout=5) as s:
    # 1. Encrypted HighGMAC login (sends 59B 0xCB frame)
    reply = send_frames(s, client.aarqRequest())
    client.parseAareResponse(reply.data)
    if client.isAuthenticationRequired:
        reply = send_frames(s, client.getApplicationAssociationRequest())
        client.parseApplicationAssociationResponse(reply.data)

    s.settimeout(0.2)
    clock = GXDLMSClock("0.0.1.0.0.255")
    ldn = GXDLMSData("0.0.42.0.0.255")
    img = GXDLMSImageTransfer("0.0.44.0.0.255")

    # 2. Repeated encrypted GET (0xC8), SET (0xC9), and small ACTION (42B 0xCB)
    for _ in range(10):
        send_frames(s, client.read(ldn, 2))
        send_frames(s, client.read(clock, 2))
    send_frames(s, client.write(clock, 2))
    send_frames(s, img.imageVerify(client))
