#!/usr/bin/env bash
# setup_hadoop.sh - single-node Hadoop for CST4067 / MigrateSafe
#
# The same script runs on the local VirtualBox VM and on the Azure VM.
# It is safe to run again: finished steps are skipped, configs are rewritten.
#
# Usage:
#   bash setup_hadoop.sh            install + configure + start Hadoop
#   bash setup_hadoop.sh --smoke    same, then run a small word-count test job
#   bash setup_hadoop.sh --configs-only   only rewrite the four XML files and env lines
#
# Settings you can override, e.g.  YARN_MB=3072 bash setup_hadoop.sh
#   HADOOP_VERSION (3.3.6)   YARN_MB (2048)   CONTAINER_MB (512)
set -euo pipefail

HADOOP_VERSION="${HADOOP_VERSION:-3.3.6}"
HADOOP_HOME="${HADOOP_HOME:-$HOME/hadoop}"
DATA_DIR="${HADOOP_DATA_DIR:-$HOME/hadoopdata}"
YARN_MB="${YARN_MB:-2048}"
CONTAINER_MB="${CONTAINER_MB:-512}"
BASE_URL="https://archive.apache.org/dist/hadoop/common/hadoop-${HADOOP_VERSION}"
CONF_DIR="$HADOOP_HOME/etc/hadoop"
MARK_BEGIN="# >>> cst4067 hadoop >>>"
MARK_END="# <<< cst4067 hadoop <<<"

MODE="full"
case "${1:-}" in
  --smoke) MODE="smoke" ;;
  --configs-only) MODE="configs" ;;
  "") ;;
  *) echo "Unknown option: $1 (use --smoke or --configs-only)"; exit 2 ;;
esac

step() { printf '\n==> %s\n' "$*"; }
die()  { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -ne 0 ] || die "Run this as your normal user, not with sudo (it uses sudo itself where needed)."

# Replace a marked block in a file (removes the old copy first, so reruns don't duplicate it)
put_block() {
  local file="$1" body="$2"
  touch "$file"
  sed -i "/^${MARK_BEGIN}\$/,/^${MARK_END}\$/d" "$file"
  printf '%s\n%s\n%s\n' "$MARK_BEGIN" "$body" "$MARK_END" >> "$file"
}

# ---------------------------------------------------------------- 1. Java
install_java() {
  step "1/7 Java 11"
  if ! command -v javac >/dev/null 2>&1 || ! javac -version 2>&1 | grep -q ' 11\.'; then
    sudo apt-get update
    sudo apt-get install -y openjdk-11-jdk-headless wget openssh-client
  else
    echo "Java 11 already installed."
  fi
  JAVA_HOME="$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")"
  export JAVA_HOME
  echo "JAVA_HOME=$JAVA_HOME"
}

# ---------------------------------------------------------------- 2. Hadoop
install_hadoop() {
  step "2/7 Hadoop $HADOOP_VERSION"
  if [ -x "$HADOOP_HOME/bin/hadoop" ] && \
     ls "$HADOOP_HOME/share/hadoop/common/hadoop-common-${HADOOP_VERSION}.jar" >/dev/null 2>&1; then
    echo "Already installed in $HADOOP_HOME - skipping download."
    return
  fi
  [ ! -e "$HADOOP_HOME" ] || die "$HADOOP_HOME exists but is not a complete Hadoop $HADOOP_VERSION. Move it away and rerun."
  local tmp; tmp="$(mktemp -d)"
  ( cd "$tmp"
    wget --tries=5 --continue "$BASE_URL/hadoop-${HADOOP_VERSION}.tar.gz"
    wget --tries=5 "$BASE_URL/hadoop-${HADOOP_VERSION}.tar.gz.sha512"
    # Apache's .sha512 file names the release-candidate file (hadoop-X-RC1.tar.gz), so
    # `sha512sum -c` cannot find it; compare the 128-hex-digit hashes directly instead.
    expected=$(grep -oE '[0-9a-fA-F]{128}' "hadoop-${HADOOP_VERSION}.tar.gz.sha512" | head -1 | tr 'A-F' 'a-f')
    actual=$(sha512sum "hadoop-${HADOOP_VERSION}.tar.gz" | cut -d' ' -f1)
    [ -n "$expected" ] && [ "$expected" = "$actual" ] \
      || die "Checksum mismatch - download is corrupt, nothing was installed."
    echo "SHA-512 verified: ${actual:0:16}..."
    tar -xzf "hadoop-${HADOOP_VERSION}.tar.gz" )
  mv "$tmp/hadoop-${HADOOP_VERSION}" "$HADOOP_HOME"
  rm -rf "$tmp"
  echo "Installed to $HADOOP_HOME (archive verified with SHA-512, then deleted)."
}

# ---------------------------------------------------------------- 3. Environment
write_env() {
  step "3/7 Environment variables"
  [ -n "${JAVA_HOME:-}" ] || JAVA_HOME="$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")"
  put_block "$HOME/.bashrc" "export JAVA_HOME=$JAVA_HOME
export HADOOP_HOME=$HADOOP_HOME
export HADOOP_CONF_DIR=\$HADOOP_HOME/etc/hadoop
export HADOOP_MAPRED_HOME=\$HADOOP_HOME
export PATH=\$PATH:\$HADOOP_HOME/bin:\$HADOOP_HOME/sbin"
  put_block "$CONF_DIR/hadoop-env.sh" "export JAVA_HOME=$JAVA_HOME
export HADOOP_HEAPSIZE_MAX=512m
export PDSH_RCMD_TYPE=ssh"
  export HADOOP_HOME HADOOP_CONF_DIR="$CONF_DIR" HADOOP_MAPRED_HOME="$HADOOP_HOME"
  export PATH="$PATH:$HADOOP_HOME/bin:$HADOOP_HOME/sbin"
  echo "Updated ~/.bashrc and hadoop-env.sh (marked block, safe to rerun)."
}

# ---------------------------------------------------------------- 4. Config files
write_configs() {
  step "4/7 core-site, hdfs-site, mapred-site, yarn-site"
  mkdir -p "$DATA_DIR/namenode" "$DATA_DIR/datanode"
  for f in core-site.xml hdfs-site.xml mapred-site.xml yarn-site.xml; do
    [ -f "$CONF_DIR/$f.orig" ] || cp "$CONF_DIR/$f" "$CONF_DIR/$f.orig" 2>/dev/null || true
  done

  cat > "$CONF_DIR/core-site.xml" <<EOF
<?xml version="1.0"?>
<configuration>
  <property><name>fs.defaultFS</name><value>hdfs://localhost:9000</value></property>
</configuration>
EOF

  cat > "$CONF_DIR/hdfs-site.xml" <<EOF
<?xml version="1.0"?>
<configuration>
  <property><name>dfs.replication</name><value>1</value></property>
  <property><name>dfs.namenode.name.dir</name><value>file://$DATA_DIR/namenode</value></property>
  <property><name>dfs.datanode.data.dir</name><value>file://$DATA_DIR/datanode</value></property>
  <property><name>dfs.namenode.http-address</name><value>localhost:9870</value></property>
  <!-- start-dfs.sh reaches the SecondaryNameNode by SSH to this host. Pinning it to localhost
       keeps the from="127.0.0.1,..." restriction on the passwordless key working on cloud VMs,
       where the hostname resolves to the private IP instead of a loopback address. -->
  <property><name>dfs.namenode.secondary.http-address</name><value>localhost:9868</value></property>
</configuration>
EOF

  cat > "$CONF_DIR/mapred-site.xml" <<EOF
<?xml version="1.0"?>
<configuration>
  <property><name>mapreduce.framework.name</name><value>yarn</value></property>
  <property><name>mapreduce.application.classpath</name><value>\$HADOOP_MAPRED_HOME/share/hadoop/mapreduce/*:\$HADOOP_MAPRED_HOME/share/hadoop/mapreduce/lib/*</value></property>
  <property><name>yarn.app.mapreduce.am.env</name><value>HADOOP_MAPRED_HOME=$HADOOP_HOME</value></property>
  <property><name>mapreduce.map.env</name><value>HADOOP_MAPRED_HOME=$HADOOP_HOME</value></property>
  <property><name>mapreduce.reduce.env</name><value>HADOOP_MAPRED_HOME=$HADOOP_HOME</value></property>
  <property><name>yarn.app.mapreduce.am.resource.mb</name><value>$CONTAINER_MB</value></property>
  <property><name>yarn.app.mapreduce.am.command-opts</name><value>-Xmx$((CONTAINER_MB * 8 / 10))m</value></property>
  <property><name>mapreduce.map.memory.mb</name><value>$CONTAINER_MB</value></property>
  <property><name>mapreduce.reduce.memory.mb</name><value>$CONTAINER_MB</value></property>
</configuration>
EOF

  cat > "$CONF_DIR/yarn-site.xml" <<EOF
<?xml version="1.0"?>
<configuration>
  <property><name>yarn.nodemanager.aux-services</name><value>mapreduce_shuffle</value></property>
  <property><name>yarn.nodemanager.env-whitelist</name><value>JAVA_HOME,HADOOP_COMMON_HOME,HADOOP_HDFS_HOME,HADOOP_CONF_DIR,CLASSPATH_PREPEND_DISTCACHE,HADOOP_YARN_HOME,HADOOP_HOME,PATH,LANG,TZ,HADOOP_MAPRED_HOME</value></property>
  <property><name>yarn.nodemanager.resource.memory-mb</name><value>$YARN_MB</value></property>
  <property><name>yarn.scheduler.minimum-allocation-mb</name><value>256</value></property>
  <property><name>yarn.scheduler.maximum-allocation-mb</name><value>$YARN_MB</value></property>
  <property><name>yarn.nodemanager.vmem-check-enabled</name><value>false</value></property>
  <property><name>yarn.resourcemanager.webapp.address</name><value>localhost:8088</value></property>
</configuration>
EOF
  echo "Wrote 4 config files to $CONF_DIR (originals kept as *.orig)."
  echo "HDFS data lives in $DATA_DIR (survives reboots)."
}

# ---------------------------------------------------------------- 5. SSH to localhost
setup_ssh() {
  step "5/7 Passwordless SSH to this machine (for start-dfs.sh / start-yarn.sh)"
  local key="$HOME/.ssh/id_ed25519_hadoop" host; host="$(hostname)"
  mkdir -p "$HOME/.ssh"; chmod 700 "$HOME/.ssh"
  [ -f "$key" ] || ssh-keygen -q -t ed25519 -N "" -C "hadoop-localhost@$host" -f "$key"
  local pub; pub="$(cat "$key.pub")"
  touch "$HOME/.ssh/authorized_keys"
  # from= restricts this passphrase-less key to logins from this machine only
  grep -qF "$pub" "$HOME/.ssh/authorized_keys" || \
    printf 'from="127.0.0.1,::1,127.0.1.1" %s\n' "$pub" >> "$HOME/.ssh/authorized_keys"
  chmod 600 "$HOME/.ssh/authorized_keys"
  if ! grep -q "id_ed25519_hadoop" "$HOME/.ssh/config" 2>/dev/null; then
    printf '\nHost localhost 127.0.0.1 0.0.0.0 %s\n    IdentityFile ~/.ssh/id_ed25519_hadoop\n    IdentitiesOnly yes\n' "$host" >> "$HOME/.ssh/config"
  fi
  chmod 600 "$HOME/.ssh/config"
  ssh-keyscan -H localhost 0.0.0.0 "$host" >> "$HOME/.ssh/known_hosts" 2>/dev/null || true
  ssh -o BatchMode=yes localhost true && ssh -o BatchMode=yes 0.0.0.0 true \
    || die "ssh localhost still asks for a password/passphrase. Check sshd is running: systemctl is-active ssh"
  echo "ssh localhost works with no prompt."
}

# ---------------------------------------------------------------- 6. Format (once)
format_hdfs() {
  step "6/7 Format HDFS (first run only)"
  if [ -d "$DATA_DIR/namenode/current" ]; then
    echo "Already formatted - skipping (re-formatting would wipe HDFS)."
  else
    hdfs namenode -format -nonInteractive
  fi
}

# ---------------------------------------------------------------- 7. Start
start_hadoop() {
  step "7/7 Start HDFS and YARN"
  jps | grep -qw NameNode        || start-dfs.sh
  jps | grep -qw ResourceManager || start-yarn.sh
  hdfs dfsadmin -safemode wait
  hdfs dfs -mkdir -p "/user/$USER" /user/hadoop/input
  echo; jps
  echo; hdfs dfsadmin -report | grep -E 'Live datanodes|Configured Capacity|DFS Remaining' || true
}

smoke_test() {
  step "Smoke test: word count on a tiny file"
  local out=/tmp/cst4067-smoke-out
  printf 'hello hadoop\nhello azure\nhello local vm\n' > /tmp/cst4067-smoke.txt
  hdfs dfs -rm -r -f -skipTrash /tmp/cst4067-smoke.txt "$out" >/dev/null 2>&1 || true
  hdfs dfs -mkdir -p /tmp
  hdfs dfs -put -f /tmp/cst4067-smoke.txt /tmp/
  hadoop jar "$HADOOP_HOME/share/hadoop/mapreduce/hadoop-mapreduce-examples-${HADOOP_VERSION}.jar" \
    wordcount /tmp/cst4067-smoke.txt "$out"
  echo; echo "Result (expect hello 3):"; hdfs dfs -cat "$out/part-r-00000"
  hdfs dfs -rm -r -f -skipTrash /tmp/cst4067-smoke.txt "$out" >/dev/null
}

# ---------------------------------------------------------------- main
echo "CST4067 Hadoop setup on $(hostname) as $USER  (mode: $MODE)"
if [ "$MODE" = "configs" ]; then
  [ -x "$HADOOP_HOME/bin/hadoop" ] || die "Hadoop is not installed in $HADOOP_HOME yet - run without --configs-only first."
  write_env; write_configs
  echo; echo "Done. Restart Hadoop to apply: stop-yarn.sh; stop-dfs.sh; start-dfs.sh; start-yarn.sh"
  exit 0
fi
install_java
install_hadoop
write_env
write_configs
setup_ssh
format_hdfs
start_hadoop
[ "$MODE" = "smoke" ] && smoke_test
echo
echo "All done. Open a new terminal (or run: source ~/.bashrc) so hdfs/hadoop are on your PATH."
echo "Web UIs (inside this machine): NameNode http://localhost:9870   YARN http://localhost:8088"
echo "Before shutting down: stop-yarn.sh; stop-dfs.sh"
