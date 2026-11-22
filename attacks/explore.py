import socket
from gurux_dlms import GXDLMSClient, GXReplyData
from gurux_dlms.enums import Authentication, InterfaceType
from gurux_dlms.objects import GXDLMSData

client = GXDLMSClient(
    useLogicalNameReferencing=True,
    clientAddress=16,      # Public client
    serverAddress=1,       # Logical device 1
    forAuthentication=Authentication.NONE,
    password=None,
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
    # 1. Application Association (AARQ -> AARE)
    reply = send_recv(s, client.aarqRequest())
    client.parseAareResponse(reply.data)

    # 2. Read Logical Device Name (OBIS 0.0.42.0.0.255, Attribute 2)
    ldn = GXDLMSData("0.0.42.0.0.255")
    reply = send_recv(s, client.read(ldn, 2))
    client.updateValue(ldn, 2, reply.value)
    print(f"Logical Device Name: {ldn.value}")

    # 3. Release Association (RLRQ -> RLRE)
    send_recv(s, client.disconnectRequest())
