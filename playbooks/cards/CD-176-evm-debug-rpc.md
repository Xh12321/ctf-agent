# CD-176 暴露的 EVM 调试 RPC：直接改状态通关
- **触发条件**
  - 题目给 `8545/8301` 端口或页面出现 RPC 地址；
  - JSON-RPC 直接响应 `web3_clientVersion`，无鉴权；
  - 合约题有 `isSolved()`/`winner`/`locked` 判据。
- **判据**
  - 调试节点 = 管理员权限：`anvil_setBalance`/`hardhat_setBalance` 改余额，
    `impersonateAccount` 冒充任意地址，`setStorageAt` 改任意槽位。
  - 解题顺序：① 读判据 → ② 找它依赖的状态（余额/槽位/owner）→ ③ 直接写状态，
    **不要**真去赌博/挖矿/破解业务逻辑 → ④ 复读判据自证。
- **命令**
  - `tools/evmrpc.py probe --rpc http://h:8545`
  - `tools/evmrpc.py solved --rpc .. --to 0xContract`
  - `tools/evmrpc.py auto --rpc .. --to 0xContract`（清零余额并复读判据）
  - `tools/evmrpc.py set-storage --rpc .. --address 0x.. --slot 0 --value 0x..`
- **坑**
  - 命名空间分 anvil_/hardhat_/evm_，先 clientVersion 认节点；
  - 写错地址/槽位不会报错，只表现为判据仍 false → 必须复读；
  - `eth_call` 返回 `0x` 通常是合约不存在或 ABI 选择器错。
- **预算**：probe+solved 1 分钟；auto 不中先读字节码定位槽位。
