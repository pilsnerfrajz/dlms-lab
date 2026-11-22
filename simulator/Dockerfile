FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
RUN git clone --depth 1 https://github.com/Gurux/Gurux.DLMS.Net.git .
RUN dotnet publish Gurux.DLMS.Simulator.Net/Gurux.DLMS.Simulator.Net.csproj -c Release -o /app \
    && find /src/Gurux.DLMS.Simulator.Net -maxdepth 2 -name "*.xml" -exec cp {} /app/ \;

FROM mcr.microsoft.com/dotnet/runtime:9.0
WORKDIR /app
COPY --from=build /app .
EXPOSE 4059/tcp 4059/udp
ENTRYPOINT ["sh", "-c", "dotnet Gurux.DLMS.Simulator.Net.dll -p 4059 -i WRAPPER -t Verbose -x $(ls /app/*.xml | head -n 1)"]
