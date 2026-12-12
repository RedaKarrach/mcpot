# Wazuh manager for the agent-trap lab: the stock image plus the mcpot decoder
# and rules, a syslog listener for the analyst, and no indexer.
#
# The stock image ships Filebeat to forward alerts to a Wazuh indexer. The lab
# has no indexer, Filebeat exits for lack of certificates, and its s6 finish
# script then stops the whole container. Filebeat is replaced by a no-op here;
# alerts stay in /var/ossec/logs/alerts/alerts.json, which is what the lab
# test reads. Add the indexer and dashboard from Wazuh's own compose files if
# you want the Wazuh UI.
FROM wazuh/wazuh-manager:4.14.11

# Files under /wazuh-config-mount are copied over /var/ossec at start-up by
# the image's init script (cont-init.d/0-wazuh-init, mount_files).
COPY ossec.conf /wazuh-config-mount/etc/ossec.conf
COPY local_decoder.xml /wazuh-config-mount/etc/decoders/local_decoder.xml
COPY local_rules.xml /wazuh-config-mount/etc/rules/local_rules.xml

RUN printf '#!/bin/sh\n# agent-trap lab: no indexer, so no Filebeat. See deploy/agent-trap/wazuh/Dockerfile.\nexec sleep infinity\n' \
        > /etc/services.d/filebeat/run \
    && chmod 0755 /etc/services.d/filebeat/run
