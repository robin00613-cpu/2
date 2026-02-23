FROM ctfhub/pwn_xinetd

COPY files/start.sh /start.sh
COPY files/flag.sh /flag.sh
COPY files/pwn.xinetd.conf /etc/xinetd.d/pwn

COPY src/ /app/

COPY src/seccomp.json /tmp/seccomp.json

RUN patchelf --set-interpreter /app/ld.so /app/pwn
RUN patchelf --set-rpath "/app/" /app/pwn

RUN chmod 444 /tmp/seccomp.json
