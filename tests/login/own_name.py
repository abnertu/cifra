"""Own org.freedesktop.secrets on the session bus until a signal."""

import signal

from jeepney.bus_messages import message_bus
from jeepney.io.blocking import open_dbus_connection

connection = open_dbus_connection("SESSION")
reply = connection.send_and_get_reply(message_bus.RequestName("org.freedesktop.secrets"))
print(connection.unique_name, reply.body[0], flush=True)
signal.pause()
