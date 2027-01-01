# elicitool


## Setup

1. Using image: https://downloads.raspberrypi.com/raspios_lite_armhf/images/raspios_lite_armhf-2024-11-19/2024-11-19-raspios-bookworm-armhf-lite.img.xz

2. create empty `ssh` file in bootfs partition to enable ssh connectivity

3. create `~/.ssh/authorized_keys` file and put public key

4. set hostname, wlan country, timezone with `sudo raspi-config`

5. freeze existing kernel 6.6 packages 
```
dpkg-query -W -f='${db:Status-Status} ${binary:Package}\n' \
    'linux-image-*' 'linux-headers-*' 'linux-kbuild-*' |
    awk '$1 == "installed" {print $2}' |
    xargs -r sudo apt-mark hold
```

6. `sudo apt update`
7. `sudo apt install git libgmp3-dev gawk qpdf bison flex make autoconf libtool texinfo xxd hostapd build-essential libpcap-dev tcpdump`
8. `git clone https://github.com/seemoo-lab/nexmon.git`
9. `cd nexmon/buildtools/isl-0.10`
10. `./configure`
11. `make`
12. `sudo make install`
13. `sudo ln -s /usr/local/lib/libisl.so /usr/lib/arm-linux-gnueabihf/libisl.so.10`
14. `cd ~/nexmon/buildtools/mpfr-3.1.4`
15. `autoreconf -f -i`
16. `./configure`
17. `make`
18. `sudo make install`
19. `sudo ln -s /usr/local/lib/libmpfr.so /usr/lib/arm-linux-gnueabihf/libmpfr.so.4`
20. `cd ~/nexmon/utilities/nexutil/`
21. `make`
22. `sudo make install`
23. `source ~/nexmon/setup_env.sh`
24. `cd ~/nexmon`
25. `make`
26. `cd ~ && git clone git@github.com:shbutkhuzi/elicitool.git`
27. `cd elicitool`
28. `sudo -E bash setup.sh copy`
29. `sudo -E bash setup.sh make`
30. `sudo -E bash setup.sh make install-firmware`
31. 
```
sudo nmcli device set wlan0 managed no
sudo ip link set wlan0 down
sudo iw phy phy1 interface add mon0 type monitor
sudo ip link set mon0 up
sudo iw dev mon0 set channel 36 80MHz
```
32. `sudo bash wlan0-ap.sh start`
33. install go
```
cd /tmp
wget https://go.dev/dl/go1.27.5.linux-armv6l.tar.gz
sudo tar -C /usr/local -xzf go1.27.5.linux-armv6l.tar.gz
echo 'export PATH="/usr/local/go/bin:$HOME/go/bin:$PATH"' >> ~/.bashrc
source ~/.bashrc
```
34. `cd ~/elicitool/go-tests`
35. `CC=/usr/bin/gcc go build -o main .`
