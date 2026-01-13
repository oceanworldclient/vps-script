#!/bin/bash
# bt-block-strict.sh - 严格封禁 BT（无限速，直接DROP）

set -e

echo "======================================"
echo "BT 严格封禁规则部署"
echo "======================================"

# 1. 安装依赖
echo "[1/4] 安装依赖..."
apt update -y
apt install xtables-addons-common iptables-persistent -y

# 2. 清理旧规则（可选）
read -p "是否清除现有 FORWARD 规则? (y/N): " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    iptables -F FORWARD
    ip6tables -F FORWARD
    echo "已清除旧规则"
fi

# 3. IPv4 规则
echo "[2/4] 配置 IPv4 封禁规则..."

# P2P 协议检测 - 直接 DROP
iptables -A FORWARD -m ipp2p --edk --kazaa --gnu --bit --apple --dc --soul --winmx --ares -j DROP

# BT 特征字符串 - 直接 DROP
BT_STRINGS=(
    "BitTorrent"
    "BitTorrent protocol"
    "peer_id="
    ".torrent"
    "announce.php?passkey="
    "torrent"
    "announce"
    "info_hash"
    "tracker"
    "get_peers"
    "announce_peer"
    "find_node"
)

for str in "${BT_STRINGS[@]}"; do
    iptables -A FORWARD -m string --string "$str" --algo bm --to 65535 -j DROP
done

# BT 端口 - 直接 DROP
iptables -A FORWARD -p tcp -m multiport --dports 6881:6889,6969,51413 -j DROP
iptables -A FORWARD -p udp -m multiport --dports 6881:6889,6969,51413 -j DROP

# 4. IPv6 规则
echo "[3/4] 配置 IPv6 封禁规则..."

ip6tables -A FORWARD -m ipp2p --edk --kazaa --gnu --bit --apple --dc --soul --winmx --ares -j DROP

for str in "${BT_STRINGS[@]}"; do
    ip6tables -A FORWARD -m string --string "$str" --algo bm --to 65535 -j DROP
done

ip6tables -A FORWARD -p tcp -m multiport --dports 6881:6889,6969,51413 -j DROP
ip6tables -A FORWARD -p udp -m multiport --dports 6881:6889,6969,51413 -j DROP

# 5. 严格限制并发连接数（对付加密 BT）
echo "[4/4] 限制并发连接数..."
# 超过限制直接 REJECT/DROP，让 BT 客户端无法工作
iptables -A FORWARD -p tcp --syn -m connlimit --connlimit-above 200 --connlimit-mask 32 -j REJECT --reject-with tcp-reset
iptables -A FORWARD -p udp -m connlimit --connlimit-above 150 --connlimit-mask 32 -j DROP

ip6tables -A FORWARD -p tcp --syn -m connlimit --connlimit-above 200 --connlimit-mask 32 -j REJECT --reject-with tcp-reset
ip6tables -A FORWARD -p udp -m connlimit --connlimit-above 150 --connlimit-mask 32 -j DROP

# 6. 保存规则
netfilter-persistent save
systemctl enable netfilter-persistent

echo ""
echo "======================================"
echo "✓ BT 封禁规则部署完成！"
echo "======================================"
echo ""
echo "查看规则："
echo "  iptables -L FORWARD -n -v"
echo ""
echo "查看匹配统计："
echo "  watch -n 1 'iptables -L FORWARD -n -v | head -30'"
echo ""
