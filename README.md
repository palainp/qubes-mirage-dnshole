Qubes-Mirage-DNShole
====================

This repository takes its roots from [qubes-mirage-firewall], [qubes-miragevpn] and [mirage-hole]. All of them are licensed under BSD-2-Clause licence, therefore this unikernel has the same license.

This unikernel serves as an "in-chain" service virtual machine which:
  - load at startup a list of blocked domains
  - inspects packets that target the Qubes default resolver addresses (more precisely, it inspects packets that target the same addresses as its DNS resolver addresses taken from QubesDB, see notes below)
  - check it the DNS requested domain is present in the blocked list
  - reply with "localhost" if it's present and notify with a popup showing the blocked domain
  - forward to uplink if not
  - every other packets are forwarded uplink

The blocking list is loaded from a tar file dumped as the root disk of the AppVM, and is read-only. In order to update the list, you'll need to re-run the `qvm-volume import` command.

Building and running as Qubes AppVM
-----------------------------------
To build, you can either compile it with a configured opam environnement:
```bash
mirage configure -t xen
make depend
make build
```
Or using the docker/podman script, e.g. with podman:
```bash
sudo systemctl start podman
git clone https://github.com/palainp/qubes-mirage-dnshole.git
cd qubes-mirage-dnshole
./build-with.sh podman
```
And check the resulting hashsum.

To create a Qubes AppVM (this is similar to the procedure for qubes-mirage-firewall):
Run those commands in dom0 to create a `sys-mirage-dnshole` kernel and an AppVM using that kernel (replace the name of your AppVM where you build your unikernel `dev`, and the corresponding directory `sys-mirage-dnshole`):
```bash
mkdir -p /var/lib/qubes/vm-kernels/mirage-dnshole/
cd /var/lib/qubes/vm-kernels/mirage-dnshole/
qvm-run -p dev 'cat qubes-mirage-hole/dist/qubes-dnshole.xen' > vmlinuz
qvm-create \
  --property kernel=mirage-dnshole \
  --property kernelopts='' \
  --property memory=128 \
  --property maxmem=128 \
  --property netvm=sys-firewall \
  --property provides_network=True \
  --property vcpus=1 \
  --property virt_mode=pvh \
  --property audiovm='' \
  --label=green \
  --class StandaloneVM \
  sys-mirage-dnshole
qvm-features sys-mirage-dnshole no-default-kernelopts 1
qvm-features mirage-firewall skip-update 1
```

About the amount of memory dedicated to the unikernel, there are two notes to keep in mind:
- the internal DNS trie memory usage depends on the size of the list, you may need to adapt the memory allocated for the unikernel according to your list, and the proposed value is known to work with the following proposed list.
- using `--subdomains=true` increases the memory used by the DNS trie, so you must increase the memory to 200MB. Otherwise, either the unikernel crashes with OOM, or it burns the CPU to 100% because it triggers a full GC for each packet.

In order to use it, you will also need to download a blocking list (or create it by yourself), tar store it, as a tarball in the root volume of your unikernel VM:
```bash
qvm-run -p dev 'curl https://blocklistproject.github.io/Lists/tracking.txt -o tracking.txt && tar cvf tracking.tar tracking.txt && cat tracking.tar' > tracking.tar
qvm-volume import sys-mirage-dnshole:root tracking.tar
```
You also may want to name differently you blocking list, or store multiple different files in the same tarball. To change the file read in the tarball, you need to change the command line parameter of the unikernel:
```bash
qvm-prefs --set sys-mirage-dnshole -- kernelopts '--blocklist-name=theotherlistname.txt'
```

It is possible to use the unikernel as an ALLOW filter with the additional argument:
```bash
qvm-prefs --set sys-mirage-dnshole -- kernelopts '--pass=true'
```
In this mode, the domain list holds the allowed names: queries for listed names are forwarded upstream, and every other name is answered with localhost.

It is possible to configure if the presence of a domain also implies its subdomains are in the list with the additional argument:
```bash
qvm-prefs --set sys-mirage-dnshole -- kernelopts '--subdomains=true'
```

You need to specify all your arguments as the same `kernelopts` value.

Various notes
-------------

Be aware that any DNS request that use other addresses than the one of the unikernel (e.g., 10.139.1.1 and 10.139.1.2) won't be inspected. It's definitely possible to inspect every first packet for every flows, but it will slow down the bandwidth and is not activated so far.

The current unikernel has some limitations such as:
  - the unikernel is very new and is not tested as what qubes-mirage-firewall is
  - for a name present in the list, only A and AAAA queries get a localhost address. Other query types (MX, TXT...) get an empty but valid answer
  - the netvm property cannot be change on the fly, I'm trying to keep the code simple but I'll work on that at some point
  - the unikernel does not support commands, nor firewalling rules, you'll need to chain multiple unikernels

[qubes-mirage-firewall]: https://github.com/mirage/qubes-mirage-firewall
[qubes-miragevpn]: https://github.com/robur-coop/qubes-miragevpn
[mirage-hole]: https://github.com/jmid/mirage-hole

