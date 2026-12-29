FROM ubuntu:24.04
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server iptables python3
# Akun lemah, sengaja, hanya untuk lab terisolasi
RUN useradd -m -s /bin/bash labuser && echo 'labuser:lab123' | chpasswd
RUN mkdir -p /run/sshd /srv/web \
 && echo 'PasswordAuthentication yes' > /etc/ssh/sshd_config.d/00-lab.conf \
 && echo '<h1>Server lab</h1>' > /srv/web/index.html
CMD ["sh", "-c", "python3 -m http.server 80 --directory /srv/web & exec /usr/sbin/sshd -D -e"]
