import socket
import time
from gurux_dlms import GXReplyData
from gurux_dlms.enums import Authentication, InterfaceType, Security
from gurux_dlms.objects import GXDLMSImageTransfer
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
client.ciphering.blockCipherKey = bytes.fromhex(
    "000102030405060708090A0B0C0D0E0F"
)
client.ciphering.authenticationKey = bytes.fromhex(
    "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF"
)
client.ciphering.invocationCounter = int(time.time())


def send_frames(sock, frames):
    if isinstance(frames, (bytes, bytearray)):
        frames = [frames]
    flat = [
        f
        for item in frames
        for f in (item if isinstance(item, list) else [item])
    ]
    reply = GXReplyData()
    for frame in flat:
        print(f"TX ({len(frame)}B): {frame.hex(' ')}")
        sock.sendall(frame)
        try:
            data = sock.recv(4096)
            print(f"RX: {data.hex(' ')}")
            client.getData(data, reply)
        except (TimeoutError, ValueError):
            pass
    return reply


firmware_image = b"BENIGN_FW_V1.0\x00\x00" + (b"\xFF" * 10224)
img = GXDLMSImageTransfer("0.0.44.0.0.255")
img.imageBlockSize = 2048

with socket.create_connection(("meter", 4059), timeout=5) as s:
    # 1. Authenticate (HighGMAC)
    reply = send_frames(s, client.aarqRequest())
    client.parseAareResponse(reply.data)
    if client.isAuthenticationRequired:
        reply = send_frames(s, client.getApplicationAssociationRequest())
        client.parseApplicationAssociationResponse(reply.data)

    print(f"Negotiated max PDU size: {client.maxReceivePDUSize}")
    img.imageBlockSize = client.maxReceivePDUSize - 100

    s.settimeout(0.2)

    # 2. Execute encrypted Class 18 transfer lifecycle
    block_count = [0]
    send_frames(
        s, img.imageTransferInitiate(client, "fw_v1.0", len(firmware_image))
    )
    send_frames(s, img.imageBlockTransfer(client, firmware_image, block_count))
    send_frames(s, img.imageVerify(client))
    send_frames(s, img.imageActivate(client))
