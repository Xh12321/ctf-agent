# CD-206 工控/电力协议：先看端口与报文，再用 scapy/pymodbus 手搓

- **触发条件**
  - 目标端口出现 102（IEC 104）、502（Modbus）、20000（DNP3）、102/2404（IEC 104 常见）、
    161/162（SNMP）、47808（BACnet）、44818（EtherNet/IP）、502/1024（厂商私有）；
  - 附件是 pcap，含周期性小报文、功能码字节；
  - 题面出现 SCADA/PLC/RTU/测控/调度/电力。

- **判据（先解析，再发）**
  1. pcap 先分类：`tshark -r x.pcap -q -z io,phs` 看协议分层；`tshark -r x.pcap -Y "modbus || iec60870 || dnp3"`。
  2. 认协议特征：
     - **Modbus/TCP**：MBAP 头（事务号2+协议号2=0+长度2+单元号1），功能码 1/3/4/5/6/16；
     - **S7comm**：TPKT(03 00)+COTP(02 F0 80)+S7 头（32 01 …）；
     - **IEC 60870-5-104**：起始字节 0x68、APDU 长度、控制域 4 字节（I/S/U 帧），ASDU 类型 1/3/7/13/30/36/45/100；
     - **DNP3**：0x0564 起始、链路层 CRC；
     - **GOOSE/SV**：以太网 type 0x88B8/0x88BA。
  3. 能读就先用现成库：`pymodbus`（Modbus 客户端）、`python-snap7`（S7）、`scapy`（任意手搓）。
  4. 写入/控制类功能码（5/6/16、S7 写、104 遥控）**先确认题目允许**，别把靶场写坏。

- **命令**
  - 解析：`tshark -r x.pcap -Y modbus -V | head -100`
  - Modbus 读：`python -c "from pymodbus.client import ModbusTcpClient as C; c=C('ip',502); print(c.read_holding_registers(0,10))"`
  - S7 读：`python -c "import snap7; c=snap7.client.Client(); c.connect('ip',0,1); print(c.db_read(1,0,100))"`
  - scapy 手搓 104：`IP()/TCP(dport=102)/Raw(load=bytes.fromhex('680700000000'))`
  - 抓包：`tcpdump -i any -w x.pcap port 102 or port 502`

- **坑**
  - 104 的 I 帧要带发送/接收序号，手搓时先抄 pcap 里的控制域；
  - Modbus 单元号（slave id）常被忽略，错了会超时；
  - 工控题多为"读配置/读寄存器找 flag"，少破坏性写入。
