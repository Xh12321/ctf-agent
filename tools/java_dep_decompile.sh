#!/bin/bash
# java_dep_decompile —— maven 坐标 → jar → javap 一条龙。
#
# 动机(g-28 血泪):框架行为是题眼时(Bean Validation EL 上下文、模板引擎
# resolver 链、反序列化 gadget 可用性),靠版本号/CVE 记忆推理不可靠且烧轮次;
# 拉精确版本 jar 看 javap 字节码 5 分钟定案。**先反编译,后推理。**
#
# 用法:
#   bash java_dep_decompile.sh <group:artifact:version> [类名ERE过滤] [--sig]
# 例:
#   bash java_dep_decompile.sh org.hibernate.validator:hibernate-validator:6.1.5.Final \
#        'SimpleELContext|RootResolver'
#   bash java_dep_decompile.sh javax.xml.bind:jaxb-api:2.3.1 '' --sig   # 只看全部签名
#
# 说明:
#   - 依赖 curl + unzip + javap;javap 常不在 PATH,自动补 /usr/lib/jvm/*/bin。
#   - jar 缓存在 /tmp/javadep/<artifact>-<version>/(重复调用不重下)。
#   - 无过滤时默认列前 40 个类;--sig 只看签名(-p)不反汇编(-c)。
set -euo pipefail

# javap PATH 兜底
if ! command -v javap >/dev/null 2>&1; then
  JVMBIN="$(ls -d /usr/lib/jvm/*/bin 2>/dev/null | head -1 || true)"
  [ -n "$JVMBIN" ] && export PATH="$PATH:$JVMBIN"
fi
command -v javap >/dev/null 2>&1 || { echo '[!] javap not found (install a JDK first)' >&2; exit 1; }
command -v unzip >/dev/null 2>&1 || { echo '[!] unzip not found' >&2; exit 1; }

GAV="${1:?usage: java_dep_decompile.sh <group:artifact:version> [class ERE] [--sig]}"
FILTER="${2:-}"
MODE="${3:-}"
group="${GAV%%:*}"; rest="${GAV#*:}"
artifact="${rest%%:*}"; version="${rest##*:}"
[ "$group" = "$rest" ] || [ "$artifact" = "$version" ] && { echo "[!] need group:artifact:version, got: $GAV" >&2; exit 1; }

path="${group//./\/}/$artifact/$version/$artifact-$version.jar"
dir="/tmp/javadep/$artifact-$version"
jar="$dir/$artifact-$version.jar"
mkdir -p "$dir"
if [ ! -s "$jar" ]; then
  echo "[*] downloading https://repo1.maven.org/maven2/$path"
  curl -sSf -o "$jar" "https://repo1.maven.org/maven2/$path"
fi
if [ ! -d "$dir/unz" ]; then
  mkdir -p "$dir/unz"
  (cd "$dir/unz" && unzip -q "$jar")
fi

JFLAGS="-p -c"
[ "$MODE" = "--sig" ] && JFLAGS="-p"

cd "$dir/unz"
if [ -n "$FILTER" ]; then
  classes="$(find . -name '*.class' | sed 's|^\./||; s|\.class$||; s|/|.|g' | grep -E "$FILTER" | head -40)"
else
  classes="$(find . -name '*.class' | sed 's|^\./||; s|\.class$||; s|/|.|g' | head -40)"
fi
[ -z "$classes" ] && { echo "[!] no class matches ERE: $FILTER"; exit 1; }

echo "[*] $artifact-$version: $(echo "$classes" | wc -l) class(es) [flags: javap $JFLAGS]"
while IFS= read -r c; do
  echo
  echo "===== $c ====="
  javap $JFLAGS -cp "$dir/unz" "$c"
done <<< "$classes"
