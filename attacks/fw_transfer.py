import socket
from gurux_dlms import GXReplyData
from gurux_dlms.enums import Authentication, InterfaceType
from gurux_dlms.objects import GXDLMSImageTransfer
from gurux_dlms.secure import GXDLMSSecureClient

client = GXDLMSSecureClient(
    useLogicalNameReferencing=True,
    clientAddress=18,
    serverAddress=1,
    forAuthentication=Authentication.HIGH,
    password=b"Gurux",
    interfaceType=InterfaceType.WRAPPER,
)

def send_frames(sock, frames):
    if isinstance(frames, (bytes, bytearray)):
        frames = [frames]
    flat = [f for item in frames for f in (item if isinstance(item, list) else [item])]
    reply = GXReplyData()
    for frame in flat:
        print(f"TX: {frame.hex(' ')}")
        sock.sendall(frame)
        try:
            data = sock.recv(4096)
            print(f"RX: {data.hex(' ')}")
            client.getData(data, reply)
        except TimeoutError:
            pass
    return reply

# Benign 512-byte dummy firmware payload
firmware_image = b"BENIGN_FW_V1.0\x00\x00" + (b"\xFF" * 496)

img = GXDLMSImageTransfer("0.0.44.0.0.255")
img.imageBlockSize = 128

with socket.create_connection(("meter", 4059), timeout=5) as s:
    # 1. Authenticate (Client 18)
    reply = send_frames(s, client.aarqRequest())
    client.parseAareResponse(reply.data)
    if client.isAuthenticationRequired:
        reply = send_frames(s, client.getApplicationAssociationRequest())
        client.parseApplicationAssociationResponse(reply.data)

    # Short timeout for uninstantiated Class 18 object on simulator
    s.settimeout(0.2)

    # 2. Execute full Class 18 transfer lifecycle
    block_count = [0]
    send_frames(s, img.imageTransferInitiate(client, "fw_v1.0", len(firmware_image)))
    send_frames(s, img.imageBlockTransfer(client, firmware_image, block_count))
    send_frames(s, img.imageVerify(client))
    send_frames(s, img.imageActivate(client))
