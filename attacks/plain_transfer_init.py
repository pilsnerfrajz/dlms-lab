from gurux_dlms import GXReplyData
from gurux_dlms.enums import Authentication, InterfaceType
from gurux_dlms.objects import GXDLMSImageTransfer
from gurux_dlms.secure import GXDLMSSecureClient
import socket

client = GXDLMSSecureClient(
    useLogicalNameReferencing=True,
    clientAddress=18,
    serverAddress=1,
    forAuthentication=Authentication.HIGH,
    password=b"Gurux",
    interfaceType=InterfaceType.WRAPPER,
)

def send_recv(sock, frames):
    if isinstance(frames, (bytes, bytearray)):
        frames = [frames]
    reply = GXReplyData()
    for frame in frames:
        print(f"TX: {frame.hex(' ')}")
        sock.sendall(frame)
        data = sock.recv(4096)
        print(f"RX: {data.hex(' ')}")
        client.getData(data, reply)
    return reply

with socket.create_connection(("meter", 4059), timeout=5) as s:
    # 1. Association + High-Level Security (HLS) challenge-response
    reply = send_recv(s, client.aarqRequest())
    client.parseAareResponse(reply.data)
    if client.isAuthenticationRequired:
            reply = send_recv(s, client.getApplicationAssociationRequest())
            client.parseApplicationAssociationResponse(reply.data)

    # 2. Class 18 Image Transfer Initiate (Method 1)
    img = GXDLMSImageTransfer("0.0.44.0.0.255")
    send_recv(s, img.imageTransferInitiate(client, "fw_v1", 1024))

    send_recv(s, client.disconnectRequest())
