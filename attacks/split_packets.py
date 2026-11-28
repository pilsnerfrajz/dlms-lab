import socket
import time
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

def send_frames(sock, frames, chunk_size=None):
    if isinstance(frames, (bytes, bytearray)):
        frames = [frames]
    flat = [f for item in frames for f in (item if isinstance(item, list) else [item])]
    reply = GXReplyData()
    for frame in flat:
        print(f"TX ({len(frame)}B): {frame.hex(' ')}")
        if chunk_size:
            for i in range(0, len(frame), chunk_size):
                sock.sendall(frame[i:i + chunk_size])
                time.sleep(0.01)  # Force separate TCP segments
        else:
            sock.sendall(frame)
        try:
            data = sock.recv(4096)
            print(f"RX: {data.hex(' ')}")
            client.getData(data, reply)
        except TimeoutError:
            pass
    return reply

firmware_image = b"BENIGN_FW_V1.0\x00\x00" + (b"\xFF" * 496)
img = GXDLMSImageTransfer("0.0.44.0.0.255")
img.imageBlockSize = 128

with socket.create_connection(("meter", 4059), timeout=5) as s:
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    # 1. Authenticate normally
    reply = send_frames(s, client.aarqRequest())
    client.parseAareResponse(reply.data)
    if client.isAuthenticationRequired:
        reply = send_frames(s, client.getApplicationAssociationRequest())
        client.parseApplicationAssociationResponse(reply.data)

    s.settimeout(0.2)

    # 2. Send Class 18 stages split into 3-byte TCP packets
    block_count = [0]
    send_frames(s, img.imageTransferInitiate(client, "fw_v1.0", len(firmware_image)), chunk_size=3)
    send_frames(s, img.imageBlockTransfer(client, firmware_image, block_count), chunk_size=3)
    send_frames(s, img.imageVerify(client), chunk_size=3)
    send_frames(s, img.imageActivate(client), chunk_size=3)
