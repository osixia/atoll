package system

// Only the agent starts this client, once it has installed both filters.
// The distribution service is masked, including on the installation tree.
// Private name resolution keeps the TLS name and the exact filtered IP.
const timeService = `[Unit]
Description=Osixia Atoll authenticated time
BindsTo=osixia-atoll-agent.service
After=osixia-atoll-agent.service
StartLimitIntervalSec=0

[Service]
Type=exec
User=_chrony
ExecStart=/usr/sbin/chronyd -U -n -4 -f /etc/chrony/chrony.conf
RuntimeDirectory=chrony
RuntimeDirectoryMode=0700
StateDirectory=chrony
StateDirectoryMode=0750
BindReadOnlyPaths=/run/osixia-atoll/time/chrony.conf:/etc/chrony/chrony.conf
BindReadOnlyPaths=/run/osixia-atoll/time/authority.pem:/etc/chrony/osixia-atoll-authority.pem
BindReadOnlyPaths=/run/osixia-atoll/time/hosts:/etc/hosts
BindReadOnlyPaths=/usr/lib/osixia-atoll/time-nsswitch.conf:/etc/nsswitch.conf
CapabilityBoundingSet=CAP_SYS_TIME
AmbientCapabilities=CAP_SYS_TIME
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
ProtectKernelModules=yes
RestrictAddressFamilies=AF_INET AF_UNIX AF_NETLINK
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
Restart=on-failure
RestartSec=30s
`
