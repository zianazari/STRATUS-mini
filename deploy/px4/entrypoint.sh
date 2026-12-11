#!/bin/sh
# Starts one PX4 SITL instance (SIH physics, no Gazebo) on the swarm's radio
# channel. Replaces the image's own entrypoint, which points MAVLink at the
# Docker host instead.
#
#   PX4_INSTANCE  0..3; PX4 sets MAV_SYS_ID = instance + 1
#   PX4_HOME_LAT, PX4_HOME_LON  start position (simulator homes prints them)
#   RADIO_HOST    the radio channel's host name (default: radio)
#
# PX4's ground-station link sends to 127.0.0.1:14550 and latches onto the
# first station that answers. "-t <ip>" makes the radio channel its partner
# from the start. Only the ground-station link is changed; the offboard,
# payload and gimbal links stay inside the container.
set -eu
: "${PX4_INSTANCE:?set PX4_INSTANCE}"
RADIO_HOST="${RADIO_HOST:-radio}"
RC=/opt/px4/etc/init.d-posix/px4-rc.mavlink

ip=""
for _ in $(seq 60); do
  ip=$(getent ahostsv4 "$RADIO_HOST" | awk '/STREAM/ {print $1; exit}')
  [ -n "$ip" ] && break
  sleep 1
done
[ -n "$ip" ] || { echo "px4-entrypoint: cannot resolve $RADIO_HOST" >&2; exit 1; }

# mavlink only parses an IPv4 address after -t, hence the lookup above.
sed -i "s|^mavlink start -x -u \$udp_gcs_port_local |mavlink start -x -t $ip -u \$udp_gcs_port_local |" "$RC"
grep -q -- "-t $ip -u \$udp_gcs_port_local" "$RC" || { echo "px4-entrypoint: could not patch $RC" >&2; exit 1; }
echo "px4-entrypoint: instance $PX4_INSTANCE (sysid $((PX4_INSTANCE + 1))), home $PX4_HOME_LAT,$PX4_HOME_LON, radio $RADIO_HOST ($ip)"

# -d: no interactive shell (there is no terminal in compose)
exec /opt/px4/bin/px4 -d -i "$PX4_INSTANCE"
