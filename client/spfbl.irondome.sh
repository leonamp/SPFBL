#!/bin/bash
#
# SPFBL Irondome installer for cPanel, DirectAdmin, pure Exim and
# Postfix panels. The control panel is detected automatically.
# Pure Exim is supported on Debian and Ubuntu, with Exim 4.92 or newer.
# On CyberPanel, aaPanel, iRedMail and CWP, a compiled Exim works as a
# gateway on port 25, in front of their Postfix. The same gateway works in
# front of Stalwart running in a Docker Compose project (2.20).
#
# Since 2.21 the MTA client installed at /usr/local/bin/spfbl is the Python
# one (client/spfbl.py): it keeps the same commands, outputs and exit codes
# of spfbl.sh 3.19, reads /etc/spfbl/spfbl.conf instead of settings inside
# the script, and its own "install" command carries the settings of the
# previous bash client into that file and keeps the old script at
# /usr/local/bin/spfbl.sh for the administration commands.
#
# Usage as root:
#    ./spfbl.irondome.sh [install|update|uninstall|firewall] [SPAMCENTER_API_KEY]
#
# Connection diagnosis (changes nothing; also offered after a failure of
# install or update):
#    ./spfbl.irondome.sh diagnose
# The installed client has the same diagnosis ("spfbl diagnose") and an
# hourly check ("spfbl monitor") that e-mails the local postmaster when
# SPFBL is unreachable. "uninstall" first tells SPFBL that the server left
# (POST /client/uninstall/, servers with an access key only), so the
# account gets an uninstallation notice instead of a "stopped" one.
#
# Gateway only (CyberPanel, aaPanel, iRedMail and CWP), for a switch in steps:
#    ./spfbl.irondome.sh prepare [SPAMCENTER_API_KEY]
#        Everything but the switch: Exim is compiled and configured and
#        Postfix gets its internal ports. Port 25 stays with Postfix.
#    ./spfbl.irondome.sh switch
#        Exim takes port 25. If it fails, Postfix gets port 25 back.
#    ./spfbl.irondome.sh rollback
#        Postfix gets port 25 back at once. "switch" goes forward again.
# "install" runs prepare and switch together.
#
# install and prepare configure the SPFBL client first (as "config"
# below): without a valid SPFBL access key and a FQDN hostname validated
# by the SPFBL server, nothing is changed. update uses the spfbl.conf
# already there; without it, it asks for the key when run on a terminal,
# and otherwise goes on querying by IP, as before.
#
# Authentication on port 25 (gateway): the gateway does not offer AUTH on
# port 25, so the installation waits for 24 hours of Postfix log without
# authenticated logins there. When the administrator knows that nobody
# authenticates on port 25 anymore, the check can be skipped:
#    SPFBL_SASL_PORT25=none ./spfbl.irondome.sh install
#
# Installations not validated yet on a real host (CyberPanel and aaPanel):
# the code exists, but they are refused until the first installation together
# with SPFBL.net. For that validation only:
#    SPFBL_UNVALIDATED=yes ./spfbl.irondome.sh install
#
# Stalwart in Docker Compose (2.20): the gateway takes port 25 of the host
# and Docker publishes the port 25 of the Stalwart container only on
# 127.0.0.1:2525 (one line of the Compose file changes; rollback and
# uninstall put it back). Condition: the SPF, reverse DNS and DMARC
# verifications and the spam filter of Stalwart are turned off, because
# SPFBL does them before and Stalwart only sees the gateway address. The
# installer changes these settings through the Stalwart management API and
# asks for its administrator password on the terminal (never stored), or:
#    STALWART_ADMIN_USER=admin STALWART_ADMIN_PASSWORD=... ./spfbl.irondome.sh install
# STALWART_URL=http://host:port replaces the address of the management API
# (default: port 8080 of the container). Ports 465, 587 and 993 stay with
# Stalwart. Validated with Stalwart 1.2.3 on Ubuntu 24.04 (16/12/2026).
#
# Detection only (changes nothing):
#    ./spfbl.irondome.sh detect
#        Shows the control panel, the mail server (the process on port 25)
#        and the Linux found, and whether the Irondome supports them. A
#        server with a control panel uses the installation for that panel;
#        the pure MTA installation is only for servers without a panel.
#        Unsupported combinations: contact admin@spfbl.net with these lines.
#
# SPFBL client configuration only (no panel, package or MTA change):
#    ./spfbl.irondome.sh config
#        Writes /etc/spfbl/spfbl.conf, read by spfbl.sh 3.06 or newer,
#        with the SPFBL access key, after the SPFBL server validates the
#        hostname of this server for IPv4 and IPv6 (POST /client/).
#        Hostname: spfbl.sh sends the hostname in use by the kernel
#        (/proc/sys/kernel/hostname), so a hostname change reaches SPFBL
#        at once. It must be the FQDN of this server (hostnamectl
#        set-hostname mx.example.com).
#        The key already in the file is kept; it is asked for (without
#        echo) when there is none and, since 2.16, when SPFBL refuses it
#        as revoked, expired or invalid: up to 3 new keys, and Enter
#        cancels. The new key is written only after SPFBL accepts it.
#        Optional environment variables:
#           SPFBL_KEY=...        replaces the key in the file;
#           SPFBL_GROUP=...      group allowed to read the file (the MTA
#                                user group; detected from Exim).
#
# The optional Spamcenter API key adds the Spamcenter databases to
# clamav-unofficial-sigs, as client/spfbl.spamcenter.sh does. Without the
# key in the command line, install and update take the key registered in
# the SPFBL account (spamcenter_api_key), read with the SPFBL access key of
# /etc/spfbl/spfbl.conf: added when missing, replaced when it changed. With
# no key in the account, the key already configured is kept.
#
# Spamcenter key only, on a server already with clamav-unofficial-sigs:
#    ./spfbl.irondome.sh spamcenter
#        Adds or replaces the Spamcenter databases in user.conf with the
#        key of the SPFBL account. Nothing else is changed.
#
# Weekly version check (since 2.19): install and update also install
# /usr/local/bin/spfbl-irondome-version, run once a week by
# /etc/cron.d/spfbl-irondome-version at a random time of the machine. When
# a newer version is published on GitHub, it e-mails the local postmaster
# and tells SPFBL (POST /client/version/), which alerts the account at most
# once a week. To run it now:
#    /usr/local/bin/spfbl-irondome-version
#
# Roundcube Spam button to the SPFBL samples (since 2.17, independent from
# the Irondome: also for servers with the logical vaccines only):
#    ./spfbl.irondome.sh roundcube
#        Each message marked with the Spam button of Roundcube 1.5 or newer
#        (markasjunk plugin, cmd_learn driver) goes to the SPFBL samples
#        (POST /samples/upload/) within a minute, billed to the account.
#        Uses the SPFBL access key of /etc/spfbl/spfbl.conf; without it,
#        asks for one and writes it there. The web server never reads the
#        key: it only queues the message, and root sends the queue. For
#        now: distribution packages, iRedMail, manual installations and,
#        since 2.18, the Roundcube of cPanel (the SpamAssassin learning of
#        cPanel is kept, and each cPanel account sends at most
#        SPFBL_RC_LIMIT samples a day, 50 by default, 0 for no limit);
#        other cases are refused with a request to contact the SPFBL team.
#        Optional: SPFBL_RC_GROUP=... (group of the web server user).
#    ./spfbl.irondome.sh roundcube-remove
#        Restores the Roundcube files and removes the queue. spfbl.conf
#        and its key are kept.
#
# SPFBL is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# SPFBL is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with SPFBL. If not, see <http://www.gnu.org/licenses/>.
#
# Project SPFBL - Copyright Leandro Carlos Rodrigues - leandro@spfbl.net
# https://github.com/leonamp/SPFBL
#
# Version: 2.23

GITHUB_SPFBL="https://raw.githubusercontent.com/leonamp/SPFBL/master/client"
GITHUB_SIGS="https://raw.githubusercontent.com/extremeshok/clamav-unofficial-sigs/master"
SPFBL_CLIENT="/usr/local/bin/spfbl"
SIGS_SCRIPT="/usr/local/bin/clamav-unofficial-sigs.sh"
SIGS_DIR="/etc/clamav-unofficial-sigs"
# Present only when this script installed clamav-unofficial-sigs: an
# updater that already existed is kept by the uninstall.
SIGS_MARKER="$SIGS_DIR/.installed-by-spfbl"
CONTACT_URL="https://spfbl.net/en/contact"
CONTACT_EMAIL="admin@spfbl.net"
IRONDOME_VERSION="2.23"
SPAMCENTER_URL="https://api.spam.center/download/clamav"
SPAMCENTER_KEY=""
# Every additional database this script may configure; uninstall removes them.
ADDITIONAL_DB_FILES="spfbl.hsb spfbl.ldb spfbl.ign2 cpanel.ign2 spamcenter.ndb spamcenter.hsb"

PANEL=""
PANEL_NAME=""
DISTRO_ID=""
DISTRO_VERSION=""
DISTRO_FAMILY=""

SPFBL_CONF_DIR="/etc/spfbl"
SPFBL_CONF="$SPFBL_CONF_DIR/spfbl.conf"
SPFBL_SERVER="https://matrix.spfbl.net"
# Status of the SPFBL monitor at HetrixTools (status.spfbl.net), the same
# read-only key of spfbl.sh: only tells a scheduled maintenance apart from
# a failure when SPFBL does not answer.
HETRIX_URL="https://api.hetrixtools.com/v3/uptime-monitors?id=acf42641d16137913fcef0a2b40b4d41"
HETRIX_KEY="2e8532718d586454d2ee2bafe98a4bc9"

###########################################################################
# Common functions
###########################################################################

function fail() {
    echo "$@"
    echo "Please contact $CONTACT_EMAIL to resolve this issue."
    if [ -n "$DETECTED" ]; then
        echo "Include these lines in your message:"
        echo "$DETECTED"
    fi
    exit 1
}

###########################################################################
# Detection: control panel first, then the MTA
###########################################################################
#
# Each control panel has its own Irondome installation, because panels
# have their own automation, specialized in the MTA they support. Only a
# server with no control panel gets the installation for its pure MTA.

PANEL_FOUND=""
PANEL_VERSION=""
MTA_NAME=""
MTA_VERSION=""
MTA_NOTE=""
UNSUPPORTED_REASON=""
OS_NAME=""
DETECTED=""

function first_line() {
    [ -r "$1" ] && head -1 "$1" 2>/dev/null | tr -d '\r' | cut -c1-40
}

function detect_os_name() {
    if [ -r /etc/os-release ]; then
        OS_NAME=$( . /etc/os-release; echo "${PRETTY_NAME:-$NAME $VERSION_ID}" )
    else
        OS_NAME=$(first_line /etc/redhat-release)
    fi
    [ -n "$OS_NAME" ] || OS_NAME="unknown Linux"
}

function detect_any_panel() {
    # All known panels, supported or not. Only names and versions.
    PANEL_FOUND=""
    PANEL_VERSION=""
    if [ -x /usr/local/cpanel/cpanel ]; then
        PANEL_FOUND="cPanel"
        PANEL_VERSION=$(first_line /usr/local/cpanel/version)
    fi
    if [ -x /usr/local/directadmin/directadmin ] || [ -x /usr/local/directadmin/custombuild/build ]; then
        if [ -n "$PANEL_FOUND" ]; then
            PANEL_FOUND="$PANEL_FOUND+DirectAdmin"
            return
        fi
        PANEL_FOUND="DirectAdmin"
        PANEL_VERSION=$(sed -n 's/^version=//p' /usr/local/directadmin/conf/directadmin.conf 2>/dev/null | head -1)
    fi
    [ -n "$PANEL_FOUND" ] && return
    if [ -d /usr/local/CyberCP ]; then
        PANEL_FOUND="CyberPanel"
    elif [ -d /www/server/panel ]; then
        PANEL_FOUND="aaPanel"
    elif [ -f /etc/iredmail-release ] || [ -d /opt/iredapd ]; then
        PANEL_FOUND="iRedMail"
        PANEL_VERSION=$(first_line /etc/iredmail-release | awk '{print $1}')
    elif [ -d /usr/local/hestia ]; then
        PANEL_FOUND="HestiaCP"
        PANEL_VERSION=$(sed -n "s/^VERSION=['\"]\{0,1\}\([^'\"]*\).*/\1/p" /usr/local/hestia/conf/hestia.conf 2>/dev/null | head -1)
    elif [ -d /usr/local/vesta ]; then
        PANEL_FOUND="VestaCP/myVesta"
    elif [ -d /usr/local/mgr5 ]; then
        PANEL_FOUND="ISPmanager"
    elif [ -d /usr/local/webuzo ]; then
        PANEL_FOUND="Webuzo"
    elif [ -d /usr/local/fastpanel2 ] || [ -d /usr/local/fastpanel ]; then
        PANEL_FOUND="FASTPANEL"
    elif [ -d /usr/local/cwpsrv ]; then
        PANEL_FOUND="CWP (Control Web Panel)"
    elif [ -d /usr/local/psa ]; then
        PANEL_FOUND="Plesk"
        PANEL_VERSION=$(first_line /usr/local/psa/version | awk '{print $1}')
    elif [ -d /usr/local/ispconfig ]; then
        PANEL_FOUND="ISPConfig"
    elif [ -d /etc/webmin/virtual-server ]; then
        PANEL_FOUND="Virtualmin"
    elif [ -d /var/www/froxlor ]; then
        PANEL_FOUND="Froxlor"
    elif [ -d /home/clp ]; then
        PANEL_FOUND="CloudPanel"
    elif [ -f /etc/mailinabox.conf ]; then
        PANEL_FOUND="Mail-in-a-Box"
    elif [ -d /opt/zextras ]; then
        PANEL_FOUND="Carbonio"
    elif [ -d /opt/zimbra ]; then
        PANEL_FOUND="Zimbra"
    elif [ -d /opt/mailcow-dockerized ]; then
        PANEL_FOUND="mailcow"
    fi
}

function exim_binary() {
    local bin
    for bin in exim exim4 /usr/sbin/exim /usr/sbin/exim4; do
        command -v "$bin" >/dev/null 2>&1 && { command -v "$bin"; return 0; }
    done
    return 1
}

function detect_mta() {
    # The MTA is the process listening on port 25; when nothing listens,
    # the installed binaries tell which one is there.
    local owner bin
    MTA_NAME=""
    MTA_VERSION=""
    MTA_NOTE=""
    owner=" $(port_owner 25)"
    case "$owner" in
        *" docker-proxy "*|*" containerd"*|*" conmon "*|*" rootlessport "*|*" podman"*)
            # 2.20: a Stalwart container of a Compose project has its own installation.
            if stw_find; then
                MTA_NAME="Stalwart in Docker"
                MTA_VERSION="$STW_VERSION"
            else
                MTA_NAME="container (Docker/Podman)"
            fi
            ;;
        *" exim"*)
            # The SPFBL gateway in front of Stalwart is not a pure Exim host.
            if grep -qs '^GW_BACKEND=stalwart$' "$GW_DIR/irondome.state" && stw_find; then
                MTA_NAME="Stalwart in Docker"
                MTA_VERSION="$STW_VERSION"
                MTA_NOTE="behind the SPFBL gateway"
            else
                MTA_NAME="Exim"
            fi
            ;;
        *" master "*|*" postscreen "*)
            MTA_NAME="Postfix" ;;
        *" sendmail "*)
            MTA_NAME="Sendmail" ;;
        *" tcpserver "*|*" qmail-smtpd "*)
            MTA_NAME="qmail" ;;
        *" xinetd "*)
            [ -d /var/qmail ] && MTA_NAME="qmail" || MTA_NAME="unknown (xinetd)" ;;
        *" smtpd "*)
            MTA_NAME="OpenSMTPD" ;;
        *" couriertcpd "*|*" courieresmtpd "*)
            MTA_NAME="Courier-MTA" ;;
        *" stalwart"*)
            MTA_NAME="Stalwart" ;;
        *" maddy "*)
            MTA_NAME="Maddy" ;;
        *" java "*)
            # The SPFBL server itself (ServerSMTP) also receives on port 25.
            if pgrep -f 'SPFBL\.jar' >/dev/null 2>&1; then
                MTA_NAME="SPFBL (ServerSMTP)"
            else
                MTA_NAME="unknown (java)"
            fi
            ;;
        *" node "*)
            command -v haraka >/dev/null 2>&1 && MTA_NAME="Haraka" || MTA_NAME="unknown (node)" ;;
        *" axigen"*)
            MTA_NAME="Axigen" ;;
        *" icewarpd "*)
            MTA_NAME="IceWarp" ;;
        *" mailserver "*)
            [ -d /opt/kerio ] && MTA_NAME="Kerio Connect" || MTA_NAME="unknown (mailserver)" ;;
        " ")
            ;;
        *)
            MTA_NAME="unknown ($(echo $owner))" ;;
    esac
    if [ -z "$MTA_NAME" ]; then
        MTA_NOTE="nothing listening on port 25"
        if exim_binary >/dev/null; then
            MTA_NAME="Exim"
        elif command -v postconf >/dev/null 2>&1; then
            MTA_NAME="Postfix"
        elif [ -x /var/qmail/bin/qmail-smtpd ]; then
            MTA_NAME="qmail"
        elif [ -f /etc/smtpd.conf ] && command -v smtpd >/dev/null 2>&1; then
            MTA_NAME="OpenSMTPD"
        elif [ -f /etc/mail/sendmail.cf ]; then
            MTA_NAME="Sendmail"
        fi
    fi
    # Zimbra and Carbonio run their own Postfix.
    if [ "$MTA_NAME" = "Postfix" ] && [ -x /opt/zimbra/common/sbin/postconf ]; then
        MTA_VERSION=$(/opt/zimbra/common/sbin/postconf -h mail_version 2>/dev/null)
        return
    fi
    case "$MTA_NAME" in
        Exim)
            bin=$(exim_binary)
            [ -n "$bin" ] && MTA_VERSION=$("$bin" -bV 2>/dev/null | sed -n 's/^Exim version \([^ ]*\).*/\1/p' | head -1) ;;
        Postfix)
            MTA_VERSION=$(postconf -h mail_version 2>/dev/null) ;;
        OpenSMTPD)
            MTA_VERSION=$(smtpd -h 2>&1 | sed -n 's/.*OpenSMTPD \([^ ]*\).*/\1/p' | head -1) ;;
        Sendmail)
            MTA_VERSION=$(sendmail -d0.1 -bt </dev/null 2>/dev/null | sed -n 's/^Version \([^ ]*\).*/\1/p' | head -1) ;;
    esac
}

function detect_all() {
    detect_os_name
    detect_any_panel
    detect_mta
    local panel mta
    if [ -n "$PANEL_FOUND" ]; then
        panel="$PANEL_FOUND${PANEL_VERSION:+ $PANEL_VERSION}"
    else
        panel="no control panel"
    fi
    if [ -n "$MTA_NAME" ]; then
        mta="$MTA_NAME${MTA_VERSION:+ $MTA_VERSION}"
        if [ -n "$MTA_NOTE" ]; then
            mta="$mta ($MTA_NOTE)"
        else
            mta="$mta (port 25)"
        fi
    else
        mta="none found"
    fi
    DETECTED="Control panel: $panel
Mail server: $mta
Linux: $OS_NAME
Irondome: $IRONDOME_VERSION"
}

function select_mode() {
    # Supported combinations. Each panel has its own installation; the
    # pure MTA installation is only for servers without a panel.
    PANEL=""
    PANEL_NAME=""
    UNSUPPORTED_REASON=""
    case "$PANEL_FOUND" in
        "cPanel+DirectAdmin")
            ;;
        cPanel)
            PANEL="cpanel"; PANEL_NAME="cPanel" ;;
        DirectAdmin)
            PANEL="directadmin"; PANEL_NAME="DirectAdmin" ;;
        HestiaCP)
            # HestiaCP owns exim4.conf.template and rebuilds
            # config.autogenerated from it, so the installation is the pure
            # Exim one with the template transformation on top.
            # Validated on Debian 13 with Hestia 1.10.11 and Exim 4.98.2.
            if exim_requirements; then
                PANEL="exim"; PANEL_NAME="HestiaCP"; EXIM_PANEL="hestia"
            fi
            ;;
        iRedMail)
            PANEL="gateway"; PANEL_NAME="$PANEL_FOUND" ;;
        CyberPanel|aaPanel)
            # The code exists, but no real installation validated it yet.
            # Only for that first validation: SPFBL_UNVALIDATED=yes.
            if [ "$SPFBL_UNVALIDATED" = "yes" ]; then
                PANEL="gateway"; PANEL_NAME="$PANEL_FOUND"
            else
                UNSUPPORTED_REASON="the $PANEL_FOUND installation was not validated yet"
            fi
            ;;
        "CWP (Control Web Panel)")
            PANEL="gateway"; PANEL_NAME="CWP" ;;
        "")
            case "$MTA_NAME" in
                Exim)
                    # Validated on Ubuntu 22.04 with Exim 4.95 (26/11/2026).
                    if exim_requirements; then
                        PANEL="exim"; PANEL_NAME="Exim"
                    fi
                    ;;
                "Stalwart in Docker")
                    # Validated on Ubuntu 24.04 with Stalwart 1.2.3 in Docker
                    # Compose (16/12/2026).
                    if stw_requirements; then
                        PANEL="gateway"; PANEL_NAME="Stalwart"; GW_BACKEND="stalwart"
                    fi
                    ;;
            esac
            ;;
    esac
    [ -n "$PANEL" ]
}

function exim_requirements() {
    # Same requirements of exim_check, for the detection: Debian or Ubuntu,
    # Exim 4.92 or newer and the Debian configuration (exim4-config).
    UNSUPPORTED_REASON=""
    local family="" like major minor
    if [ -r /etc/os-release ]; then
        family=$( . /etc/os-release; echo " $ID $ID_LIKE " | tr '[:upper:]' '[:lower:]')
    fi
    if [[ $family != *" debian "* && $family != *" ubuntu "* ]]; then
        UNSUPPORTED_REASON="the pure Exim installation requires Debian or Ubuntu"
    elif [ -n "$MTA_NOTE" ]; then
        UNSUPPORTED_REASON="Exim is installed, but it is not listening on port 25"
    elif [ -z "$MTA_VERSION" ]; then
        UNSUPPORTED_REASON="the Exim version could not be read"
    else
        major=${MTA_VERSION%%.*}
        minor=${MTA_VERSION#*.}
        minor=${minor%%[!0-9]*}
        if [ "$major" -lt 4 ] || { [ "$major" -eq 4 ] && [ "${minor:-0}" -lt 92 ]; }; then
            UNSUPPORTED_REASON="the pure Exim installation requires Exim 4.92 or newer"
        elif ! command -v update-exim4.conf >/dev/null 2>&1; then
            UNSUPPORTED_REASON="the Debian Exim configuration (exim4-config) was not found"
        elif [ -f /etc/exim4/exim4.conf ]; then
            UNSUPPORTED_REASON="/etc/exim4/exim4.conf replaces the Debian configuration"
        fi
    fi
    [ -z "$UNSUPPORTED_REASON" ]
}

function unsupported() {
    echo ""
    echo "$DETECTED"
    echo ""
    if [ "$PANEL_FOUND" = "cPanel+DirectAdmin" ]; then
        echo "Both cPanel and DirectAdmin were found in this host. Installation aborted."
    elif [ -n "$UNSUPPORTED_REASON" ]; then
        echo "The Irondome cannot be installed here: $UNSUPPORTED_REASON."
    elif [ -n "$PANEL_FOUND" ]; then
        echo "The Irondome does not have an installation for $PANEL_FOUND yet."
    elif [ -z "$MTA_NAME" ]; then
        echo "No mail server was found in this host."
    elif [ "$MTA_NAME" = "SPFBL (ServerSMTP)" ]; then
        echo "This host is an SPFBL server: its ServerSMTP already does the Irondome checks."
        exit 1
    elif [ -n "$UNSUPPORTED_REASON" ]; then
        echo "The Irondome cannot be installed here: $UNSUPPORTED_REASON."
    else
        echo "The Irondome does not have an installation for pure $MTA_NAME yet."
    fi
    echo "Please contact $CONTACT_EMAIL to request it,"
    echo "and include the lines above in your message."
    exit 1
}

function detect_panel() {
    detect_all
    select_mode || unsupported
    echo "Control panel detected: $PANEL_NAME"
}

function detect_installed() {
    # What this script installed on this host, whatever the panel and the
    # MTA look like now. uninstall, update, switch and rollback decide by
    # this, never by the compatibility check of a new installation: a
    # stopped MTA, a panel installed later or an older script must never
    # keep the Irondome from being updated or removed.
    PANEL=""
    PANEL_NAME=""
    if [ -x /opt/spfbl/exim/bin/exim ] && [ -f /opt/spfbl/exim/etc/exim.conf ]; then
        PANEL="gateway"
    elif [ -f /usr/local/cpanel/etc/exim/acls/ACL_RECIPIENT_BLOCK/spfbl_end_recipient ]; then
        PANEL="cpanel"; PANEL_NAME="cPanel"
    elif [ -f /etc/exim4/spfbl/acl_check_rcpt.conf ]; then
        PANEL="exim"; PANEL_NAME="Exim"
    elif [ -f /etc/exim.acl_check_recipient.pre.conf ] && grep -qi spfbl /etc/exim.acl_check_recipient.pre.conf 2>/dev/null; then
        PANEL="directadmin"; PANEL_NAME="DirectAdmin"
    fi
    [ -n "$PANEL" ] || return 1
    detect_all
    local backend="postfix"
    if [ "$PANEL" = "gateway" ]; then
        if grep -qs '^GW_BACKEND=stalwart$' "$GW_DIR/irondome.state"; then
            backend="stalwart"
            PANEL_NAME="Stalwart"
        else
            case "$PANEL_FOUND" in
                "CWP (Control Web Panel)") PANEL_NAME="CWP" ;;
                CyberPanel|aaPanel|iRedMail) PANEL_NAME="$PANEL_FOUND" ;;
                *) PANEL_NAME="Postfix gateway" ;;
            esac
        fi
    fi
    echo "Irondome installation found: $PANEL_NAME"
    # The host changed since the installation: only a warning.
    local current="$PANEL" current_name="$PANEL_NAME"
    if select_mode; then
        if [ "$PANEL" != "$current" ]; then
            echo "WARNING: this host now looks like a $PANEL_NAME host; the installed $current_name is used."
        fi
    else
        echo "WARNING: this combination is not supported for new installations ($(echo "$DETECTED" | sed -n '1,2p' | tr '\n' ';' | sed 's/;$//'))."
    fi
    PANEL="$current"
    PANEL_NAME="$current_name"
    GW_BACKEND="$backend"
    return 0
}

function require_installed() {
    if ! detect_installed; then
        echo "SPFBL Irondome is not installed on this host."
        exit 1
    fi
}

function detect_report() {
    # "detect" command: shows what was found and changes nothing.
    detect_all
    echo "$DETECTED"
    if select_mode; then
        echo "Supported: yes ($PANEL_NAME installation)"
    else
        if [ "$MTA_NAME" = "SPFBL (ServerSMTP)" ]; then
            echo "Supported: no (this host is an SPFBL server; the Irondome is not needed)"
        elif [ -n "$UNSUPPORTED_REASON" ]; then
            echo "Supported: no ($UNSUPPORTED_REASON; contact $CONTACT_EMAIL)"
        else
            echo "Supported: no (contact $CONTACT_EMAIL to request it)"
        fi
    fi
}

function detect_distro() {
    # Distribution from /etc/os-release, with the old release files
    # as fallback for CentOS/CloudLinux 6.
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        DISTRO_ID=$(echo "$ID" | tr '[:upper:]' '[:lower:]')
        DISTRO_VERSION=${VERSION_ID%%.*}
        local like=" $(echo "$ID_LIKE" | tr '[:upper:]' '[:lower:]') "
    elif grep -qiE 'release 6' /etc/redhat-release 2>/dev/null; then
        DISTRO_ID=$(grep -qi cloudlinux /etc/redhat-release && echo cloudlinux || echo centos)
        DISTRO_VERSION="6"
        local like=" rhel "
    else
        DISTRO_ID="unknown"
    fi
    case "$DISTRO_ID" in
        almalinux|rocky|rhel|centos|cloudlinux|ol)
            DISTRO_FAMILY="rhel" ;;
        fedora)
            DISTRO_FAMILY="fedora" ;;
        debian)
            DISTRO_FAMILY="debian" ;;
        ubuntu)
            DISTRO_FAMILY="ubuntu" ;;
        *)
            if [[ $like == *" rhel "* || $like == *" centos "* ]]; then
                DISTRO_FAMILY="rhel"
            elif [[ $like == *" ubuntu "* ]]; then
                DISTRO_FAMILY="ubuntu"
            elif [[ $like == *" debian "* ]]; then
                DISTRO_FAMILY="debian"
            fi
            ;;
    esac
    if [ -z "$DISTRO_FAMILY" ]; then
        echo "Linux distro not identified."
        echo "Please contact $CONTACT_EMAIL to request it, and include the information below."
        echo ""
        cat /etc/*-release
        exit 1
    fi
    # Versions tested by the clamav-unofficial-sigs project and by this script.
    local supported=false
    case "$DISTRO_ID:$DISTRO_VERSION" in
        almalinux:8|almalinux:9|almalinux:10) supported=true ;;
        rocky:8|rocky:9|rocky:10) supported=true ;;
        rhel:8|rhel:9|rhel:10) supported=true ;;
        ol:8|ol:9|ol:10) supported=true ;;
        centos:6|centos:7|centos:8|centos:9|centos:10) supported=true ;;
        cloudlinux:6|cloudlinux:7|cloudlinux:8|cloudlinux:9|cloudlinux:10) supported=true ;;
        debian:7|debian:8|debian:9|debian:10|debian:11|debian:12|debian:13) supported=true ;;
        ubuntu:18|ubuntu:20|ubuntu:22|ubuntu:24|ubuntu:26) supported=true ;;
        fedora:*) supported=true ;;
    esac
    echo "Linux distro detected: $DISTRO_ID $DISTRO_VERSION ($DISTRO_FAMILY family)"
    if ! $supported; then
        echo "WARNING: this version was not tested yet; using the $DISTRO_FAMILY family settings."
    fi
}

function pkg_install() {
    # Installs only the given packages that are missing, without asking
    # anything. "install" of a package already installed would also
    # upgrade it, and the installer must not upgrade the host packages.
    local package missing=()
    for package in "$@"; do
        if command -v dpkg-query >/dev/null && command -v apt-get >/dev/null; then
            dpkg-query -W -f='${Status}' "$package" 2>/dev/null | grep -q 'ok installed' && continue
        elif command -v rpm >/dev/null; then
            # Also finds a package by what it provides (nmap-ncat, gnupg2...).
            rpm -q --whatprovides "$package" >/dev/null 2>&1 && continue
        fi
        missing+=("$package")
    done
    [ ${#missing[@]} -eq 0 ] && return 0
    if command -v apt-get >/dev/null; then
        # needrestart (Ubuntu) would stop asking about services and kernel.
        NEEDRESTART_SUSPEND=1 DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-upgrade "${missing[@]}"
    elif command -v dnf >/dev/null; then
        dnf install -y "${missing[@]}"
    elif command -v yum >/dev/null; then
        yum install -y "${missing[@]}"
    else
        fail "Linux installation tool not identified."
    fi
}

function install_dependencies() {
    # nmap and ncat stay: the admin may need them to query a local SPFBL instance.
    if [ "$DISTRO_FAMILY" = "debian" ] || [ "$DISTRO_FAMILY" = "ubuntu" ]; then
        apt-get update
        pkg_install nmap curl wget gzip coreutils dnsutils rsync gnupg cron perl python3
        # ncat is a separate package since Debian 10 and Ubuntu 20.04.
        pkg_install ncat 2>/dev/null || true
    else
        pkg_install nmap nmap-ncat curl wget gzip coreutils bind-utils rsync gnupg2 cronie perl python3
    fi
    for tool in curl gzip timeout python3; do
        command -v $tool >/dev/null || fail "The $tool command was not correcly installed."
    done
}

function download() {
    # Downloads to a temporary file and only replaces the destination
    # when the download succeeds and is not empty.
    local url="$1" destination="$2"
    local temp
    temp=$(mktemp) || fail "Could not create a temporary file."
    if curl -fsSL --connect-timeout 10 -m 300 "$url" -o "$temp" && [ -s "$temp" ]; then
        mkdir -p "$(dirname "$destination")"
        cat "$temp" > "$destination"
        rm -f "$temp"
    else
        rm -f "$temp"
        fail "Download failed: $url"
    fi
}

function install_client() {
    # Downloads the Python client and lets its own "install" command do the
    # rest: it writes into /etc/spfbl/spfbl.conf the settings that were made
    # by hand in the installed bash client, saves that script as
    # /usr/local/bin/spfbl.sh (which still answers the administration
    # commands) and only then replaces /usr/local/bin/spfbl. The settings of
    # a client already in Python live in the spfbl.conf and are not touched.
    local new="$SPFBL_CLIENT.new"
    download "$GITHUB_SPFBL/spfbl.py" "$new"
    if ! python3 -c 'import py_compile, sys; py_compile.compile(sys.argv[1], doraise=True)' "$new"; then
        rm -f "$new"
        fail "The new SPFBL client is invalid."
    fi
    chmod +x "$new"
    if ! python3 "$new" install "$SPFBL_CLIENT"; then
        rm -f "$new"
        fail "The new SPFBL client could not be installed at $SPFBL_CLIENT."
    fi
    rm -f "$new"
}

function client_value() {
    # Reads a configuration value: the spfbl.conf of the Python client
    # first, then the assignment inside the script, for a host still on the
    # bash client.
    local value=""
    if [ -r "$SPFBL_CONF" ]; then
        value=$(sed -n "s/^$1=\"\\?\\([^\"]*\\)\"\\?[[:space:]]*$/\\1/p" "$SPFBL_CONF" | head -1)
    fi
    if [ -z "$value" ]; then
        value=$(sed -n "s/^$1=\"\\(.*\\)\"/\\1/p" "$SPFBL_CLIENT" 2> /dev/null | head -1)
    fi
    echo "$value"
}

function access_denied() {
    if [ -r "$SPFBL_CONF" ] && grep -qE '^version="3\.0[6-9]|^version="3\.[1-9]|^VERSION = "' "$SPFBL_CLIENT" 2> /dev/null; then
        # Client with the access key: the refusal is of the key or of the hostname.
        echo "The SPFBL server refused the access key or the hostname of this server."
        echo "See the lines \"spfbl\" in the system log and the page MTA Clients of the"
        echo "SPFBL panel. To configure them again: $0 config"
        exit 1
    fi
    local myIP myHOST
    myIP=$(curl -s https://checkip.amazonaws.com/)
    myHOST=$(hostname)
    echo "Your $PANEL_NAME doesn't have permission to access the SPFBL server yet."
    echo "Please contact us to get your permission for the host $myHOST [$myIP]."
    echo "$CONTACT_URL"
    if grep -qE '^COMMAND="\$NCAT' "$SPFBL_CLIENT" 2> /dev/null \
            || grep -qE '^QUERY_CHANNEL="?tcp' "$SPFBL_CONF" 2> /dev/null; then
        # Client configured to query through ncat.
        local server port serverIP
        server=$(client_value IP_SERVIDOR)
        port=$(client_value PORTA_SERVIDOR)
        serverIP=$(dig +short A "$server" | grep -E '^[0-9.]+$' | head -1)
        echo "If this host has already it, open the port $port TCP OUT in your firewall"
        echo "and add the IP $serverIP in its whitelist."
    else
        # Client configured to query through HTTPS.
        local url host
        url=$(client_value URL_SERVIDOR)
        host=${url#*://}
        host=${host%%/*}
        echo "If this host has already it, allow outbound HTTPS (TCP 443)"
        echo "to $host in your firewall."
    fi
    exit 1
}

function find_clamd() {
    # Finds the clamd that is actually running: configuration, socket,
    # database directory and its owner. Waits up to 60 seconds for the
    # socket, because clamd only creates it after loading the databases.
    # /etc/clamd.d/*.conf: other instances of the RHEL family, like the
    # clamd@amavisd of iRedMail (/etc/clamd.d/amavisd.conf).
    local candidates=(/etc/clamd.d/scan.conf /etc/clamd.d/*.conf /etc/clamav/clamd.conf /usr/local/etc/clamd.conf /etc/clamd.conf)
    if [ "$PANEL" = "cpanel" ]; then
        candidates=(/usr/local/cpanel/3rdparty/etc/clamd.conf "${candidates[@]}")
    fi
    CLAMD_CONF=""
    CLAMD_SOCKET=""
    CLAMD_DBS=""
    CLAMD_USER=""
    local wait conf socket
    for wait in $(seq 1 12); do
        for conf in "${candidates[@]}"; do
            [ -f "$conf" ] || continue
            socket=$(awk '$1 == "LocalSocket" {print $2}' "$conf" | tail -1)
            if [ -n "$socket" ] && [ -S "$socket" ]; then
                CLAMD_CONF="$conf"
                CLAMD_SOCKET="$socket"
                break 2
            fi
        done
        sleep 5
    done
    if [ -z "$CLAMD_CONF" ]; then
        # No socket yet: keeps the first configuration found.
        for conf in "${candidates[@]}"; do
            if [ -f "$conf" ]; then
                CLAMD_CONF="$conf"
                CLAMD_SOCKET=$(awk '$1 == "LocalSocket" {print $2}' "$conf" | tail -1)
                break
            fi
        done
    fi
    if [ -n "$CLAMD_CONF" ]; then
        CLAMD_DBS=$(awk '$1 == "DatabaseDirectory" {print $2}' "$CLAMD_CONF" | tail -1)
        CLAMD_USER=$(awk '$1 == "User" {print $2}' "$CLAMD_CONF" | tail -1)
    fi
    echo "ClamAV daemon: config=${CLAMD_CONF:-none} socket=${CLAMD_SOCKET:-none} dbs=${CLAMD_DBS:-default}"
}

function rhel_scan_socket() {
    # Version 2.14: enables the socket of /etc/clamd.d/scan.conf in any
    # commented form ("#LocalSocket", "# LocalSocket") or adds it, keeping
    # any TCPSocket. A clamd left on TCP only made Exim point to a socket
    # that did not exist, and no message was scanned. With "group", the
    # socket gets the group virusgroup and mode 660, for the "mail" user of
    # DirectAdmin. Returns 0 when the file changed (clamd must restart).
    local conf=/etc/clamd.d/scan.conf group="$1" changed=1
    [ -f "$conf" ] || return 1
    if grep -q '^Example$' "$conf"; then
        sed -i '/^Example$/d' "$conf"
        changed=0
    fi
    if ! grep -qE '^[[:space:]]*LocalSocket[[:space:]]' "$conf"; then
        if grep -qE '^[[:space:]]*#[[:space:]]*LocalSocket[[:space:]]+/' "$conf"; then
            sed -i -E '0,/^[[:space:]]*#[[:space:]]*LocalSocket[[:space:]]+\//s|^[[:space:]]*#[[:space:]]*(LocalSocket[[:space:]]+/)|\1|' "$conf"
        else
            echo "LocalSocket /run/clamd.scan/clamd.sock" >> "$conf"
        fi
        if [ "$group" = "group" ]; then
            if getent group virusgroup >/dev/null && ! grep -qE '^[[:space:]]*LocalSocketGroup[[:space:]]' "$conf"; then
                echo "LocalSocketGroup virusgroup" >> "$conf"
            fi
            grep -qE '^[[:space:]]*LocalSocketMode[[:space:]]' "$conf" || echo "LocalSocketMode 660" >> "$conf"
        fi
        echo "Enabled the clamd socket in $conf."
        changed=0
    fi
    return $changed
}

function clamd_av_target() {
    # Version 2.14: what Exim uses after "clamd:" in av_scanner. The
    # LocalSocket of the clamd found by find_clamd; otherwise the TCPSocket of the
    # same configuration ("127.0.0.1 3310"). Without either, the
    # installation stops: Exim would run without scanning anything.
    CLAMD_AV=""
    if [ -n "$CLAMD_SOCKET" ]; then
        # A LocalSocket configured but not created yet: clamd only creates
        # it after loading the databases, which may take more than the
        # minute find_clamd waits on a small server.
        [ -S "$CLAMD_SOCKET" ] || echo "WARNING: $CLAMD_SOCKET does not exist yet; clamd may still be loading its databases."
        CLAMD_AV="$CLAMD_SOCKET"
        return 0
    fi
    local port addr
    if [ -n "$CLAMD_CONF" ]; then
        port=$(awk '$1 == "TCPSocket" {print $2}' "$CLAMD_CONF" | tail -1)
        addr=$(awk '$1 == "TCPAddr" {print $2}' "$CLAMD_CONF" | tail -1)
    fi
    if [ -n "$port" ]; then
        case "$addr" in
            ""|0.0.0.0|::|localhost) addr="127.0.0.1" ;;
        esac
        CLAMD_AV="$addr $port"
        echo "WARNING: clamd has no socket; Exim will use TCP ($CLAMD_AV)."
        return 0
    fi
    fail "clamd is running without socket and without TCPSocket (${CLAMD_CONF:-no configuration found}): Exim could not scan messages for viruses. Enable LocalSocket in the clamd configuration and run this installation again."
}

function av_selftest() {
    # Version 2.14: after the installation, clamd must detect the EICAR test
    # file, and the Exim user must open the socket. Only warns: the rest of
    # the installation is already done.
    local user="$1" tmp
    if [ -n "$CLAMD_SOCKET" ] && [ -S "$CLAMD_SOCKET" ] && [ -n "$user" ] && id "$user" >/dev/null 2>&1 && command -v runuser >/dev/null; then
        if ! runuser -u "$user" -- test -r "$CLAMD_SOCKET" -a -w "$CLAMD_SOCKET" 2>/dev/null; then
            echo "WARNING: the user $user cannot open $CLAMD_SOCKET: Exim is not scanning messages for viruses."
            return 1
        fi
    fi
    command -v clamdscan >/dev/null || return 0
    tmp=$(mktemp -d)
    printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$tmp/eicar.txt"
    if clamdscan ${CLAMD_CONF:+--config-file="$CLAMD_CONF"} --no-summary --stream "$tmp/eicar.txt" 2>/dev/null | grep -q 'FOUND'; then
        echo "Antivirus test: the EICAR test file was detected by clamd."
    else
        echo "WARNING: clamd did not detect the EICAR test file: Exim is not scanning messages for viruses."
    fi
    rm -rf "$tmp"
}

function clamav_dbs_ready() {
    # 2.20: true when the directory $1 (default /var/lib/clamav) has both
    # official databases, main and daily. The clamav-daemon unit of Debian
    # and Ubuntu does not start without daily ("start condition unmet"),
    # so one database alone is not enough (seen on Ubuntu 24.04,
    # 16/12/2026: main was there, daily was not, and clamd stayed down).
    local dbs="${1:-/var/lib/clamav}"
    ls "$dbs"/main.c[lv]d >/dev/null 2>&1 && ls "$dbs"/daily.c[lv]d >/dev/null 2>&1
}

function clamav_fetch_dbs() {
    # 2.20: downloads the official databases of the directory $1 with
    # freshclam (the service is stopped meanwhile, it holds the lock) and
    # says plainly when they still are not there. The usual cause is the
    # limit of the ClamAV download network: after too many downloads in a
    # day (installing and uninstalling several times does it) it refuses
    # this host for 24 hours, and clamd does not start without them.
    local dbs="${1:-/var/lib/clamav}"
    CLAMAV_DBS_FAILED=""
    command -v freshclam >/dev/null || return 1
    systemctl stop clamav-freshclam.service 2>/dev/null
    freshclam
    systemctl start clamav-freshclam.service 2>/dev/null
    clamav_dbs_ready "$dbs" && return 0
    CLAMAV_DBS_FAILED=1
    echo "WARNING: the official ClamAV databases (main and daily) could not be downloaded to $dbs."
    echo "clamd does not start without them: Exim is NOT scanning messages for viruses."
    echo "If freshclam says above that this host is rate limited (cool-down), wait until"
    echo "the time it shows, or copy main.cvd and daily.cvd from another server with ClamAV"
    echo "to $dbs (owner clamav). Then run: freshclam; systemctl restart $(clamd_unit 2>/dev/null || echo clamav-daemon)"
    return 1
}

function clamd_service_for() {
    # systemd unit that runs clamd with the configuration $1: clamd@<name>
    # of the RHEL family, or a single clamd.service whose ExecStart points
    # to it (CWP removes clamd@.service and runs amavisd.conf this way).
    local conf="$1" name unit
    case "$conf" in
        /etc/clamd.d/*.conf)
            name=$(basename "$conf" .conf)
            if systemctl cat "clamd@$name.service" >/dev/null 2>&1; then
                echo "clamd@$name.service"
                return 0
            fi
            for unit in clamd.service clamav-daemon.service; do
                if systemctl cat "$unit" 2>/dev/null | grep -E '^[[:space:]]*ExecStart' |
                        grep -qE "(-c|--config-file)[ =]$conf( |$)"; then
                    echo "$unit"
                    return 0
                fi
            done
            ;;
        /etc/clamav/clamd.conf)
            systemctl cat clamav-daemon.service >/dev/null 2>&1 && echo "clamav-daemon.service" && return 0 ;;
    esac
    return 1
}

function clamd_unit() {
    # systemd unit of the clamd found by find_clamd, if any.
    clamd_service_for "$CLAMD_CONF"
}

function clamav_tools() {
    # clamav-unofficial-sigs tests each database with clamscan and reloads
    # clamd with clamdscan. Some hosts have clamd without them (CWP).
    command -v clamscan >/dev/null && command -v clamdscan >/dev/null && return 0
    if [ "$DISTRO_FAMILY" = "rhel" ] || [ "$DISTRO_FAMILY" = "fedora" ]; then
        rpm -q epel-release >/dev/null 2>&1 || [ "$DISTRO_FAMILY" = "fedora" ] || pkg_install epel-release
        pkg_install clamav
    else
        pkg_install clamav
        command -v clamdscan >/dev/null || pkg_install clamdscan 2>/dev/null
    fi
}

function csf_allow_out() {
    # Outbound TCP port in the CSF firewall (TCP_OUT and TCP6_OUT), when
    # CSF is installed. Sanesecurity uses rsync (873); CSF rejects
    # unlisted outbound ports.
    local conf=/etc/csf/csf.conf port="$1" key changed=false value
    [ -f "$conf" ] || return 0
    for key in TCP_OUT TCP6_OUT; do
        value=$(sed -n "s/^$key[[:space:]]*=[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$conf" | head -1)
        grep -q "^$key[[:space:]]*=" "$conf" || continue
        if [[ ",$value," != *",$port,"* ]]; then
            sed -i "s/^\($key[[:space:]]*=[[:space:]]*\"[^\"]*\)\"/\1,$port\"/" "$conf"
            changed=true
        fi
    done
    if $changed; then
        echo "CSF: outbound port $port allowed (TCP_OUT/TCP6_OUT)."
        csf -r >/dev/null 2>&1
    fi
}

function select_sigs_os_conf() {
    # Base OS configuration from the clamav-unofficial-sigs project.
    if [ "$PANEL" = "cpanel" ]; then
        # cPanel always uses its own ClamAV build under /usr/local/cpanel/3rdparty,
        # on every distro, Ubuntu included.
        if [ "$DISTRO_VERSION" = "6" ]; then
            echo "os.centos6-cpanel.conf"
        else
            echo "os.centos7-cpanel.conf"
        fi
    else
        case "$DISTRO_FAMILY:$DISTRO_VERSION" in
            rhel:6) echo "os.centos6.conf" ;;
            rhel:7) echo "os.centos.conf" ;;
            rhel:*) echo "os.rhel.conf" ;;
            fedora:*) echo "os.fedora.conf" ;;
            debian:7) echo "os.debian7.conf" ;;
            debian:8) echo "os.debian8.conf" ;;
            debian:*) echo "os.debian.conf" ;;
            ubuntu:*) echo "os.ubuntu.conf" ;;
        esac
    fi
}

###########################################################################
# Spamcenter databases (client/spfbl.spamcenter.sh)
###########################################################################

function spamcenter_valid_key() {
    [[ "$1" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]
}

function spamcenter_current_key() {
    # Key already configured in user.conf, if any.
    [ -f "$SIGS_DIR/user.conf" ] || return 0
    grep -oE "${SPAMCENTER_URL}/[0-9a-f-]{36}/" "$SIGS_DIR/user.conf" | head -1 | cut -d/ -f6
}

function spamcenter_check() {
    # Both files must be reachable with this key from this host.
    # The key goes only in the URL required by the provider; it is never printed.
    local code1 code2 myIP
    code1=$(curl -o /dev/null -s --head --connect-timeout 10 -m 30 -w '%{http_code}' "$SPAMCENTER_URL/$SPAMCENTER_KEY/spamcenter.ndb")
    code2=$(curl -o /dev/null -s --head --connect-timeout 10 -m 30 -w '%{http_code}' "$SPAMCENTER_URL/$SPAMCENTER_KEY/spamcenter.hsb")
    if [ "$code1" != "200" ] || [ "$code2" != "200" ]; then
        myIP=$(curl -s https://matrix.spfbl.net/whatsmyip/)
        echo "This Spamcenter API key has not permission to access Spamcenter data using IP ${myIP:-unknown}."
        echo "Nothing was changed. Please contact us: $CONTACT_URL"
        exit 1
    fi
    echo "Spamcenter API key accepted."
}

function spamcenter_account_key() {
    # Spamcenter key registered in the SPFBL account (GET /user/properties/),
    # read with the SPFBL access key of spfbl.conf. Prints the key, or
    # nothing when there is no conf, no answer or no valid key. Neither key
    # is ever printed to the terminal.
    local key ipv out code body value
    key=$(conf_value SPFBL_KEY)
    conf_key_valid "$key" || return 0
    ipv=$(conf_value IP_VERSION)
    out=$(curl ${ipv:+-$ipv} -s --connect-timeout 10 -m 30 -w '\n%{http_code}' -K /dev/fd/3 \
        "$SPFBL_SERVER/user/properties/" 2> /dev/null \
        3<<< "header = \"Authorization: Bearer $key\"")
    code=${out##*$'\n'}
    body=${out%$'\n'*}
    [ "$code" = "200" ] || return 0
    value=$(printf '%s\n' "$body" | sed -n 's/^spamcenter_api_key=//p' | head -1 | tr -d '\r' | tr 'A-F' 'a-f')
    spamcenter_valid_key "$value" && echo "$value"
}

function spamcenter_prepare() {
    # Decides the key before any change: the one given in the command line
    # (tested), else the one in the SPFBL account (not tested: the access
    # depends on the IP list kept at Spamcenter), else the one in use.
    local current account
    current=$(spamcenter_current_key)
    if [ -n "$SPAMCENTER_KEY" ]; then
        spamcenter_check
        return
    fi
    account=$(spamcenter_account_key)
    if [ -n "$account" ]; then
        SPAMCENTER_KEY="$account"
        if [ -z "$current" ]; then
            echo "Adding the Spamcenter API key of the SPFBL account."
        elif [ "$current" != "$account" ]; then
            echo "Replacing the Spamcenter API key with the one of the SPFBL account."
        else
            echo "Spamcenter API key of the SPFBL account already configured."
        fi
    elif [ -n "$current" ]; then
        SPAMCENTER_KEY="$current"
        echo "Keeping the Spamcenter API key already configured."
    fi
}

function sigs_conf_perms() {
    # user.conf holds the Spamcenter key, but the cron of
    # clamav-unofficial-sigs runs as clam_user and must read it:
    # root:<clam_group> 640. With 600, the cron skips user.conf and
    # stops updating without any visible error.
    local file="$1" group
    group=$(sed -n 's/^clam_group="\(.*\)".*/\1/p' "$SIGS_DIR/os.conf" "$SIGS_DIR/user.conf" 2>/dev/null | tail -1)
    if [ -z "$group" ] || ! getent group "$group" >/dev/null; then
        for group in clamav clamupdate clam ""; do
            [ -n "$group" ] && getent group "$group" >/dev/null && break
        done
    fi
    if [ -n "$group" ]; then
        chown "root:$group" "$file" && chmod 640 "$file"
    else
        chmod 644 "$file"
    fi
}

function spamcenter_sync() {
    # "spamcenter" command: only the Spamcenter lines of user.conf, with
    # the key of the SPFBL account. The other databases stay as they are.
    local user_conf="$SIGS_DIR/user.conf" current account
    [ -r "$SPFBL_CONF" ] || fail "There is no $SPFBL_CONF yet. Run first: $0 config"
    [ -f "$user_conf" ] && grep -q '^declare -a additional_dbs=(' "$user_conf" || \
        fail "clamav-unofficial-sigs is not configured by SPFBL Irondome on this server. Run: $0 update"
    account=$(spamcenter_account_key)
    if [ -z "$account" ]; then
        echo "There is no valid Spamcenter API key in the SPFBL account (or SPFBL did not answer)."
        echo "Nothing was changed."
        exit 1
    fi
    current=$(spamcenter_current_key)
    if [ "$current" = "$account" ]; then
        echo "The Spamcenter API key of the SPFBL account is already configured. Nothing to change."
        return 0
    fi
    # Old Spamcenter lines out, new ones before the end of the block.
    awk -v url="$SPAMCENTER_URL" -v key="$account" '
        index($0, url "/") > 0 && /spamcenter\.(ndb|hsb)/ { next }
        /^additional_update_hours=.*# spfbl.irondome.sh$/ { next }
        /^\) #END ADDITIONAL DATABASES/ {
            printf "\t%s/%s/spamcenter.ndb\n", url, key
            printf "\t%s/%s/spamcenter.hsb\n", url, key
            print
            print ""
            print "additional_update_hours=\"1\" # spfbl.irondome.sh"
            next
        }
        { print }' "$user_conf" > "$user_conf.tmp" || fail "Could not write $user_conf.tmp."
    cat "$user_conf.tmp" > "$user_conf" && rm -f "$user_conf.tmp"
    sed -i -e :a -e '/^\n*$/{$d;N;ba' -e '}' "$user_conf"
    sigs_conf_perms "$user_conf"
    if [ -z "$current" ]; then
        echo "Spamcenter API key of the SPFBL account added to $user_conf."
    else
        echo "Spamcenter API key replaced in $user_conf."
    fi
    if [ -x "$SIGS_SCRIPT" ]; then
        echo "Updating the signatures..."
        sigs_run_now > /dev/null 2>&1 || echo "clamav-unofficial-sigs returned an error: see its log."
    fi
}

function sigs_value() {
    # Effective value of a clamav-unofficial-sigs variable: the last
    # assignment, in the order the script reads its files.
    local name="$1" file value="" found
    for file in "$SIGS_DIR/master.conf" "$SIGS_DIR/os.conf" "$SIGS_DIR/user.conf"; do
        [ -f "$file" ] || continue
        found=$(sed -n "s/^[[:space:]]*${name}=[\"']\{0,1\}\([^\"' #]*\).*/\1/p" "$file" | tail -1)
        [ -n "$found" ] && value="$found"
    done
    echo "$value"
}

function sigs_run_now() {
    # 2.26: runs clamav-unofficial-sigs without its random pause. The script
    # sleeps up to max_sleep_time (minutes) before updating when
    # enable_random is "yes" and its standard input is not a terminal, so
    # that the hourly cron runs of every server do not hit the mirrors at
    # the same second. During an installation somebody is waiting for it,
    # and the pause makes no sense. Its only escape is a terminal as
    # standard input, so the terminal of the installation is given to it;
    # the configuration is not touched and the cron runs keep the pause.
    # Without a terminal (unattended installation) it runs as before.
    if (exec < /dev/tty) 2> /dev/null; then
        "$SIGS_SCRIPT" "$@" < /dev/tty
    else
        "$SIGS_SCRIPT" "$@"
    fi
}

function sigs_remove_script() {
    # --remove-script asks "Are you sure? [y/N]" twice ("This can not be
    # undone") and repeats the question on any other answer: without a
    # terminal (or with the output piped), it would wait forever. The
    # answers are given here.
    yes y | "$SIGS_SCRIPT" --remove-script
}

function sigs_uninstall() {
    # Removes clamav-unofficial-sigs only when this script installed it.
    # An updater that already existed keeps running with its own
    # databases; the SPFBL and Spamcenter ones were already taken out by
    # remove_additional_dbs.
    [ -x "$SIGS_SCRIPT" ] || return 0
    if [ -f "$SIGS_MARKER" ]; then
        sigs_remove_script
        rm -f "$SIGS_MARKER"
    else
        echo "clamav-unofficial-sigs was installed before SPFBL Irondome and was kept."
    fi
}

function remove_additional_dbs() {
    # clamav-unofficial-sigs --remove-script does not delete the additional
    # databases from the clamd directory, so they are removed here.
    local dbs="" file
    [ -f "$SIGS_DIR/os.conf" ] && dbs=$(sed -n 's/^clam_dbs="\(.*\)"/\1/p' "$SIGS_DIR/os.conf" | tail -1)
    if [ -z "$dbs" ] || [ ! -d "$dbs" ]; then
        find_clamd >/dev/null
        dbs="$CLAMD_DBS"
    fi
    if [ -n "$dbs" ] && [ -d "$dbs" ]; then
        for file in $ADDITIONAL_DB_FILES; do
            rm -f "$dbs/$file" "$dbs/$file-bak"
        done
        command -v clamdscan >/dev/null && clamdscan --reload >/dev/null 2>&1
    fi
    # Also takes them out of the configuration that remove-script keeps.
    if [ -f "$SIGS_DIR/user.conf" ]; then
        awk '/^declare -a additional_dbs=\(/{skip=1} !skip{print} /END ADDITIONAL DATABASES/{skip=0}' "$SIGS_DIR/user.conf" | grep -v '# spfbl.irondome.sh$' > "$SIGS_DIR/user.conf.tmp"
        cat "$SIGS_DIR/user.conf.tmp" > "$SIGS_DIR/user.conf" && rm -f "$SIGS_DIR/user.conf.tmp"
    fi
    echo "SPFBL and Spamcenter databases were removed from ClamAV."
}

function spfbl_ldb_url() {
    # Version 2.15: zero-day vaccines. The address of spfbl.ldb carries the
    # SHA-256 of the SPFBL access key of spfbl.conf, because
    # clamav-unofficial-sigs sends no header: the key itself never goes in
    # the URL. Accounts with active billing receive the zero-day vaccines;
    # the others, the validated ones of the public file. The key is checked
    # with an If-Modified-Since in the future, which answers 304 with no
    # download and no charge; an invalid or revoked key (403), or no key,
    # keeps the public address.
    local key hash code since
    key=$(conf_value SPFBL_KEY)
    if conf_key_valid "$key" && command -v sha256sum >/dev/null; then
        hash=$(printf '%s' "$key" | sha256sum | cut -d' ' -f1)
        since=$(LC_ALL=C date -u -d '+1 day' '+%a, %d %b %Y %H:%M:%S GMT' 2>/dev/null)
        code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 \
            ${since:+-H "If-Modified-Since: $since"} \
            "https://matrix.spfbl.net/$hash/spfbl.ldb" 2>/dev/null)
        if [ "$code" = "304" ] || [ "$code" = "200" ]; then
            echo "SPFBL vaccines: download by the access key (zero-day vaccines when the account has active billing)." >&2
            echo "https://matrix.spfbl.net/$hash/spfbl.ldb"
            return
        fi
        echo "SPFBL vaccines: the access key was not accepted (HTTP ${code:-none}); using the public file." >&2
    fi
    echo "https://matrix.spfbl.net/spfbl.ldb"
}

function configure_sigs_databases() {
    # SPFBL databases, replacing any previous block (no duplicates on reinstall).
    local user_conf="$SIGS_DIR/user.conf" urlhaus urlhaus_line="" ldb_url
    [ -f "$user_conf" ] || download "$GITHUB_SIGS/config/user.conf" "$user_conf"
    # 2.15: spfbl.ldb by the SHA-256 of the access key, when there is one.
    ldb_url=$(spfbl_ldb_url)
    # URLhaus (abuse.ch) is always disabled on install and update: SPFBL.net
    # uses ClamAV data to train its own platform, which the Spamhaus terms
    # of use forbid for that database. Already "no": nothing is changed.
    # Whoever enables it again answers for it.
    urlhaus=$(sigs_value urlhaus_enabled)
    if [ "$(echo "$urlhaus" | tr 'A-Z' 'a-z')" = "no" ]; then
        grep -q '^urlhaus_enabled=.*# spfbl.irondome.sh$' "$user_conf" && urlhaus_line=1
    else
        sed -i '/^[[:space:]]*urlhaus_enabled=/d' "$user_conf"
        urlhaus_line=1
        echo "URLhaus database disabled in clamav-unofficial-sigs (urlhaus_enabled was \"${urlhaus:-yes}\") to comply with the Spamhaus (abuse.ch) terms of use. Enabling it again is the server administrator's responsibility."
    fi
    awk '/^declare -a additional_dbs=\(/{skip=1} !skip{print} /END ADDITIONAL DATABASES/{skip=0}' "$user_conf" | grep -v '# spfbl.irondome.sh$' > "$user_conf.tmp"
    cat "$user_conf.tmp" > "$user_conf" && rm -f "$user_conf.tmp"
    # Removes the blank lines left at the end, so reinstalls don't pile them up.
    sed -i -e :a -e '/^\n*$/{$d;N;ba' -e '}' "$user_conf"
    {
        printf "\ndeclare -a additional_dbs=(\n"
        printf "\thttps://matrix.spfbl.net/spfbl.hsb\n"
        printf "\t%s\n" "$ldb_url"
        printf "\thttps://matrix.spfbl.net/spfbl.ign2\n"
        if [ "$PANEL" = "cpanel" ]; then
            printf "\thttps://matrix.spfbl.net/cpanel.ign2\n"
        fi
        if [ -n "$SPAMCENTER_KEY" ]; then
            printf "\t%s/%s/spamcenter.ndb\n" "$SPAMCENTER_URL" "$SPAMCENTER_KEY"
            printf "\t%s/%s/spamcenter.hsb\n" "$SPAMCENTER_URL" "$SPAMCENTER_KEY"
        fi
        printf ") #END ADDITIONAL DATABASES\n\n"
        if [ -n "$SPAMCENTER_KEY" ]; then
            # Spamcenter is updated every hour (user.conf overrides master.conf).
            printf 'additional_update_hours="1" # spfbl.irondome.sh\n'
        fi
        if [ -n "$urlhaus_line" ]; then
            # URLhaus: Spamhaus terms of use (see above).
            printf 'urlhaus_enabled="no" # spfbl.irondome.sh\n'
        fi
    } >> "$user_conf"
    # The file holds the Spamcenter key and the SHA-256 of the SPFBL key.
    sigs_conf_perms "$user_conf"
    # Activation required by the script (already present in recent user.conf).
    grep -q '^user_configuration_complete="yes"' "$user_conf" || echo 'user_configuration_complete="yes"' >> "$user_conf"
}

function install_sigs() {
    # Conflicts with this script when installed as a distro package.
    if command -v dpkg >/dev/null && dpkg -s clamav-unofficial-sigs >/dev/null 2>&1; then
        apt-get purge -y clamav-unofficial-sigs
    fi
    # First installation of the updater by SPFBL: marked for the uninstall.
    local fresh=false
    [ -x "$SIGS_SCRIPT" ] || fresh=true
    mkdir -p "$SIGS_DIR"
    [ "$fresh" = true ] && : > "$SIGS_MARKER"
    [ "$PANEL" = "cpanel" ] || clamav_tools
    csf_allow_out 873
    # The script and master.conf must always have the same version.
    download "$GITHUB_SIGS/clamav-unofficial-sigs.sh" "$SIGS_SCRIPT"
    chmod 755 "$SIGS_SCRIPT"
    download "$GITHUB_SIGS/config/master.conf" "$SIGS_DIR/master.conf"
    local os_conf
    os_conf=$(select_sigs_os_conf)
    download "$GITHUB_SIGS/config/os/$os_conf" "$SIGS_DIR/os.conf"
    # Adjusts the base configuration to the clamd actually installed.
    find_clamd
    {
        echo ""
        echo "# Detected by spfbl.irondome.sh from ${CLAMD_CONF:-defaults}."
        if [ -n "$CLAMD_DBS" ] && [ -d "$CLAMD_DBS" ]; then
            echo "clam_dbs=\"$CLAMD_DBS\""
            echo "clam_user=\"$(stat -c %U "$CLAMD_DBS")\""
            echo "clam_group=\"$(stat -c %G "$CLAMD_DBS")\""
        fi
        if [ -n "$CLAMD_SOCKET" ]; then
            echo "clamd_socket=\"$CLAMD_SOCKET\""
        fi
        # The base configuration may disable the reload or point it to
        # another clamd (os.rhel.conf: clamd@scan). Outside cPanel, whose
        # clamdscan is not in the PATH, the clamd found here is reloaded.
        local unit
        unit=$(clamd_unit)
        if [ "$PANEL" != "cpanel" ] && [ -n "$CLAMD_CONF" ] && command -v clamdscan >/dev/null; then
            echo "reload_dbs=\"yes\""
            echo "clamd_reload_opt=\"clamdscan --config-file=$CLAMD_CONF --reload\""
            [ -n "$unit" ] && echo "clamd_restart_opt=\"systemctl restart $unit\""
        fi
    } >> "$SIGS_DIR/os.conf"
    configure_sigs_databases
    sigs_run_now --force
    # Each action option of clamav-unofficial-sigs runs alone and exits.
    "$SIGS_SCRIPT" --install-cron
    "$SIGS_SCRIPT" --install-logrotate
}

function install_holding() {
    # Hourly: frozen messages (holding) and the connection check (monitor),
    # which e-mails the local postmaster when SPFBL is unreachable.
    echo -e '#!/bin/bash\n/usr/local/bin/spfbl holding\n/usr/local/bin/spfbl monitor > /dev/null 2>&1' > /etc/cron.hourly/spfbl-holding-check
    chmod +x /etc/cron.hourly/spfbl-holding-check
}

VERSION_CHECK="/usr/local/bin/spfbl-irondome-version"
VERSION_CRON="/etc/cron.d/spfbl-irondome-version"

function install_version_check() {
    # 2.19: once a week, at a random minute, hour and weekday chosen here
    # (the machines of the network do not query GitHub at the same time),
    # compares this version with the one published on GitHub. When there is
    # a newer one: e-mail to the local postmaster, a line in the syslog and
    # a notice to SPFBL, which alerts the account at most once a week.
    [ -d /etc/cron.d ] || return 0
    cat > "$VERSION_CHECK" << 'VERSIONEOF'
#!/bin/bash
# SPFBL Irondome: weekly check of the published version (installed by
# spfbl.irondome.sh; removed by its uninstall).
INSTALLED="@IRONDOME_VERSION@"
URL="https://raw.githubusercontent.com/leonamp/SPFBL/master/client/spfbl.irondome.sh"
CONF="/etc/spfbl/spfbl.conf"
SERVER="https://matrix.spfbl.net"

conf_value() {
    [ -r "$CONF" ] || return 0
    awk -v n="$1" 'index($0, n "=") == 1 { v = substr($0, length(n) + 2); gsub(/^"|"$/, "", v); print v }' "$CONF" | tail -1
}

command -v curl > /dev/null || exit 0
ipv=$(conf_value IP_VERSION)
latest=$(curl ${ipv:+-$ipv} -fsS --connect-timeout 10 -m 60 "$URL" 2> /dev/null \
    | sed -n 's/^IRONDOME_VERSION="\([0-9.]*\)".*/\1/p' | head -1)
[ -n "$latest" ] || exit 0
[ "$latest" = "$INSTALLED" ] && exit 0
newest=$(printf '%s\n%s\n' "$INSTALLED" "$latest" | sort -V | tail -1)
[ "$newest" = "$latest" ] || exit 0

hostname=$(tr 'A-Z' 'a-z' < /proc/sys/kernel/hostname 2> /dev/null)
[ -n "$hostname" ] || hostname=$(hostname 2> /dev/null | tr 'A-Z' 'a-z')
logger -t spfbl-irondome "SPFBL Irondome $INSTALLED is out of date: version $latest is published." 2> /dev/null

# Local postmaster.
if [ -x /usr/sbin/sendmail ]; then
    /usr/sbin/sendmail -t << MAILEOF
To: postmaster
Subject: SPFBL Irondome $INSTALLED is out of date on $hostname

The SPFBL Irondome installed on $hostname is version $INSTALLED,
but version $latest is already published.

To update, run as root:

  wget -O spfbl.irondome.sh $URL
  bash spfbl.irondome.sh update

This check runs once a week.
MAILEOF
fi

# SPFBL: alerts the account at most once a week (only with an access key).
key=$(conf_value SPFBL_KEY)
if [[ "$key" =~ ^spfbl_[A-Za-z0-9_-]{52}$ ]]; then
    curl ${ipv:+-$ipv} -s --connect-timeout 10 -m 30 -X POST -o /dev/null \
        --data "installed=$INSTALLED&latest=$latest" -K /dev/fd/3 "$SERVER/client/version/" 2> /dev/null \
        3<<< "header = \"Authorization: Bearer $key\""$'\n'"header = \"X-SPFBL-Hostname: $hostname\""
fi
exit 0
VERSIONEOF
    sed -i "s/@IRONDOME_VERSION@/$IRONDOME_VERSION/" "$VERSION_CHECK"
    chmod 700 "$VERSION_CHECK"
    # The time is kept on updates: only a new installation draws it.
    if [ ! -f "$VERSION_CRON" ]; then
        printf '# SPFBL Irondome: weekly version check.\n%d %d * * %d root %s > /dev/null 2>&1\n' \
            $((RANDOM % 60)) $((RANDOM % 24)) $((RANDOM % 7)) "$VERSION_CHECK" > "$VERSION_CRON"
        chmod 644 "$VERSION_CRON"
    fi
}

function firewall() {
    # 2.20: the firewall installer (formerly firewall.cpanel.sh, fetched
    # from GitHub) lives here. It writes the updater, schedules it every
    # hour, hooks it into CSF and runs it for the first time. The updater
    # fetches the rules of this client from SPFBL, checks that the answer
    # is a bash script and only then replaces and runs the firewall.
    local firewall="/usr/local/bin/spfbl-firewall"
    local update="/usr/local/bin/spfbl-firewall-update"
    local cron="/etc/cron.hourly/spfbl-firewall-update"
    command -v curl > /dev/null 2>&1 || fail "curl not found: it is needed by the SPFBL Firewall."
    cat > "${update}.tmp" << 'FIREWALLEOF'
#!/bin/bash
#
# SPFBL Firewall updater (installed by spfbl.irondome.sh).
# Author: Leandro Carlos Rodrigues <leandro@spfbl.net>
# Contribution of Luciano Zanita <lucianozanita@advenhost.com.br>

export PATH=/sbin:/usr/sbin:/bin:/usr/bin:/usr/local/sbin:/usr/local/bin

FIREWALL="/usr/local/bin/spfbl-firewall"
URL="https://matrix.spfbl.net/spfbl/"

TEMP=$(mktemp "${FIREWALL}.XXXXXX") || exit 1
trap 'rm -f "$TEMP"' EXIT

# -4: SPFBL knows this client by its IPv4.
# -f: an HTTP error (403 client not allowed, 503 etc.) writes no file.
if ! echo "FIREWALL" | curl -4 -s -f --connect-timeout 10 -m 300 \
        --data-binary @- "$URL" > "$TEMP"; then
    echo "Could not get the firewall from SPFBL." >&2
    exit 2
fi

# Only a bash script is accepted: any other answer must not be run.
if [ "$(head -n 1 "$TEMP")" != "#!/bin/bash" ]; then
    echo "Invalid answer from SPFBL." >&2
    exit 3
fi

chmod 755 "$TEMP"
mv -f "$TEMP" "$FIREWALL"
trap - EXIT

"$FIREWALL" > /dev/null 2>&1
FIREWALLEOF
    chmod 755 "${update}.tmp"
    mv -f "${update}.tmp" "$update"
    # Every hour. "ln -sf" also repairs a broken link and replaces the
    # copy of firewall.cpanel.sh left there by older installers.
    ln -sf "$update" "$cron"
    # CSF rebuilds its rules on restart: csfpost.sh puts ours back.
    if [ -d /etc/csf ]; then
        if [ -e /etc/csf/csfpost.sh ]; then
            if ! grep -Fxq "$firewall" /etc/csf/csfpost.sh; then
                sed -i -e '$a\'"$firewall" /etc/csf/csfpost.sh
            fi
        else
            printf '#!/bin/bash\n%s\n' "$firewall" > /etc/csf/csfpost.sh
        fi
        chmod +x /etc/csf/csfpost.sh
    fi
    # First update. A failure here does not stop the installation: the
    # hourly run tries again.
    if "$update"; then
        echo "SPFBL Firewall was successfully installed!"
    else
        echo "WARNING: the SPFBL Firewall is installed, but the first update failed."
        echo "It runs again every hour. Check that this host reaches matrix.spfbl.net"
        echo "on port 443 by IPv4 and that its IP is registered as a client at SPFBL."
    fi
}

function firewall_remove() {
    # Removes everything the SPFBL Firewall creates, in IPv4 and IPv6:
    # the jumps of INPUT (filter) and PREROUTING (raw) into SPFBL and
    # the chains SPFBL, SPFBL_LIMIT and SPFBL_BLOCK of both tables. The
    # jumps are read from the rules in place, so any older format of
    # them is removed too. Nothing outside these chains is touched.
    local ipt table parent rule chain
    for ipt in iptables ip6tables; do
        command -v "$ipt" > /dev/null 2>&1 || continue
        for table in filter raw; do
            "$ipt" -w -t "$table" -S > /dev/null 2>&1 || continue
            [ "$table" = "raw" ] && parent="PREROUTING" || parent="INPUT"
            "$ipt" -w -t "$table" -S "$parent" 2> /dev/null | grep -E -- ' -j SPFBL$' | while read -r rule; do
                # "-A INPUT ..." becomes "-D INPUT ...". The rules carry
                # no quoted text, so word splitting is safe here.
                # shellcheck disable=SC2086
                "$ipt" -w -t "$table" ${rule/#-A /-D } 2> /dev/null
            done
            for chain in SPFBL SPFBL_LIMIT SPFBL_BLOCK; do
                "$ipt" -w -t "$table" -F "$chain" 2> /dev/null
            done
            for chain in SPFBL SPFBL_LIMIT SPFBL_BLOCK; do
                "$ipt" -w -t "$table" -X "$chain" 2> /dev/null
            done
        done
    done
}

function uninstall_common() {
    # Holding routine.
    rm -f /etc/cron.hourly/spfbl-holding-check
    # 2.19: weekly version check.
    rm -f "$VERSION_CRON" "$VERSION_CHECK"
    # Firewall: the schedule and the CSF hook first, so nothing puts the
    # rules back, then the scripts and the rules themselves.
    rm -f /etc/cron.hourly/spfbl-firewall-update
    if [ -f /etc/csf/csfpost.sh ] && grep -q "/usr/local/bin/spfbl-firewall" /etc/csf/csfpost.sh; then
        sed -i '/\/usr\/local\/bin\/spfbl-firewall/d' /etc/csf/csfpost.sh
    fi
    rm -f /usr/local/bin/spfbl-firewall-update /usr/local/bin/spfbl-firewall
    rm -f /usr/local/bin/spfbl-firewall.??????
    firewall_remove
}

###########################################################################
# cPanel functions
###########################################################################

function cpanel_exim_option() {
    # Changes parameters in the Exim Configuration Manager interface.
    local option_name=$1 option_value=$2
    if grep -q "^${option_name}=" /etc/exim.conf.localopts; then
        sed -i "s/^${option_name}=.*/${option_name}=${option_value}/" /etc/exim.conf.localopts
    else
        echo "${option_name}=${option_value}" >> /etc/exim.conf.localopts
    fi
}

function cpanel_local_option() {
    # Sets "key = value" in the @CONFIG@ section of /etc/exim.conf.local.
    local key=$1 value=$2
    if grep -q "^${key} = " /etc/exim.conf.local; then
        sed -i "s/^${key} = .*/${key} = ${value}/" /etc/exim.conf.local
    elif grep -q "@CONFIG@" /etc/exim.conf.local; then
        sed -i "/@CONFIG@/a ${key} = ${value}" /etc/exim.conf.local
    else
        printf "@CONFIG@\n\n${key} = ${value}\n" >> /etc/exim.conf.local
    fi
}

function cpanel_install_clamav() {
    /usr/local/cpanel/scripts/update_local_rpm_versions --edit target_settings.clamav installed
    if [ -x /usr/local/cpanel/scripts/check_cpanel_pkgs ]; then
        /usr/local/cpanel/scripts/check_cpanel_pkgs --fix --targets=clamav
    else
        /usr/local/cpanel/scripts/check_cpanel_rpms --fix --targets=clamav
    fi
}

function cpanel_configure_exim() {
    download "$GITHUB_SPFBL/spfbl_end_recipient" /usr/local/cpanel/etc/exim/acls/ACL_RECIPIENT_BLOCK/spfbl_end_recipient
    download "$GITHUB_SPFBL/spfbl_begin_smtp_dkim" /usr/local/cpanel/etc/exim/acls/ACL_SMTP_DKIM_BLOCK/spfbl_begin_smtp_dkim
    download "$GITHUB_SPFBL/spfbl_begin_check_message_pre" /usr/local/cpanel/etc/exim/acls/ACL_CHECK_MESSAGE_PRE_BLOCK/spfbl_begin_check_message_pre
    cpanel_exim_option "spfbl_end_recipient" "1"
    cpanel_exim_option "spfbl_begin_smtp_dkim" "1"
    cpanel_exim_option "spfbl_begin_check_message_pre" "1"
    cpanel_exim_option "acl_delay_unknown_hosts" "0"
    cpanel_exim_option "acl_dkim_disable" "0"
    cpanel_exim_option "acl_dkim_bl" "0"
    cpanel_exim_option "acl_spam_scan_secondarymx" "0"
    cpanel_exim_option "acl_outgoing_spam_scan" "0"
    cpanel_exim_option "acl_outgoing_spam_scan_over_int" "0"
    cpanel_exim_option "acl_default_exiscan" "0"
    cpanel_exim_option "acl_default_spam_scan" "0"
    cpanel_exim_option "acl_default_spam_scan_check" "0"
    cpanel_exim_option "acl_slow_fail_block" "0"
    touch /etc/exim.conf.local
    # Legacy spamd interface: every query now goes through the SPFBL client.
    sed -i '/^spamd_address = /d' /etc/exim.conf.local
    cpanel_local_option "timeout_frozen_after" "7d"
    cpanel_local_option "smtp_accept_max" "250"
    /usr/local/cpanel/scripts/buildeximconf
    /usr/local/cpanel/scripts/restartsrv_exim
}

function cpanel_uninstall() {
    sigs_uninstall
    rm -f /usr/local/cpanel/etc/exim/acls/ACL_RECIPIENT_BLOCK/spfbl_end_recipient
    rm -f /usr/local/cpanel/etc/exim/acls/ACL_SMTP_DKIM_BLOCK/spfbl_begin_smtp_dkim
    rm -f /usr/local/cpanel/etc/exim/acls/ACL_CHECK_MESSAGE_PRE_BLOCK/spfbl_begin_check_message_pre
    cpanel_exim_option "acl_delay_unknown_hosts" "1"
    cpanel_exim_option "acl_dkim_disable" "1"
    cpanel_exim_option "acl_dkim_bl" "0"
    cpanel_exim_option "acl_spam_scan_secondarymx" "1"
    cpanel_exim_option "acl_outgoing_spam_scan" "0"
    cpanel_exim_option "acl_outgoing_spam_scan_over_int" "0"
    cpanel_exim_option "acl_default_exiscan" "0"
    cpanel_exim_option "acl_default_spam_scan" "1"
    cpanel_exim_option "acl_default_spam_scan_check" "1"
    cpanel_exim_option "acl_slow_fail_block" "1"
    if [ -f /etc/exim.conf.local ]; then
        sed -i '/^timeout_frozen_after = /d;/^spamd_address = /d;/^smtp_accept_max = /d' /etc/exim.conf.local
    fi
    /usr/local/cpanel/scripts/buildeximconf
    /usr/local/cpanel/scripts/restartsrv_exim
}

###########################################################################
# DirectAdmin functions
###########################################################################

DA_BUILD="/usr/local/directadmin/custombuild/build"

function da_set_key() {
    local file="$1" key="$2" sep="$3" value="$4" keep="$5"
    touch "$file"
    if grep -qE "^[[:space:]]*${key}[[:space:]]*${sep}" "$file"; then
        if [ "$keep" != "keep" ]; then
            sed -i -E "s|^[[:space:]]*${key}[[:space:]]*${sep}.*|${key} ${sep} ${value}|" "$file"
        fi
    else
        echo "${key} ${sep} ${value}" >> "$file"
    fi
}

function da_unset_key() {
    local file="$1" key="$2" value="$3"
    [ -f "$file" ] || return 0
    awk -v k="$key" -v v="$value" '
        { line = $0; sub(/^[[:space:]]+/, "", line) }
        index(line, k) == 1 && substr(line, length(k) + 1) ~ /^[[:space:]]*=/ && (v == "" || index($0, v) > 0) { next }
        { print }' "$file" > "$file.tmp"
    cat "$file.tmp" > "$file" && rm -f "$file.tmp"
}

function da_restart_exim() {
    if command -v systemctl >/dev/null 2>&1 &&
       [ -d /run/systemd/system ] &&
       systemctl cat exim.service >/dev/null 2>&1; then
        systemctl restart exim.service
    elif [ -x /etc/init.d/exim ]; then
        /etc/init.d/exim restart
    elif command -v service >/dev/null 2>&1; then
        service exim restart
    else
        echo "ERROR: Exim service manager not found." >&2
        return 1
    fi
}

function da_install_clamav() {
    if [ "$DISTRO_FAMILY" = "debian" ] || [ "$DISTRO_FAMILY" = "ubuntu" ]; then
        pkg_install clamav clamav-daemon clamav-freshclam
    else
        # ClamAV comes from EPEL on the RHEL family.
        rpm -q epel-release >/dev/null 2>&1 || pkg_install epel-release
        pkg_install clamav clamd clamav-update
        # The packaged scan.conf ships disabled ("Example") and without the
        # socket that Exim uses (RHEL guide of clamav-unofficial-sigs).
        local changed=no
        rhel_scan_socket group && changed=yes
        command -v setsebool >/dev/null && setsebool -P antivirus_can_scan_system 1
        if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
            systemctl enable --now clamav-freshclam.service 2>/dev/null
            systemctl enable --now clamd@scan 2>/dev/null
            # 2.14: a clamd already running only creates the socket when
            # it starts again.
            [ "$changed" = "yes" ] && systemctl restart clamd@scan
        fi
    fi
    # Enables ClamAV and disables the other spam filters.
    "$DA_BUILD" update
    "$DA_BUILD" set clamav yes
    "$DA_BUILD" set easy_spam_fighter no
    "$DA_BUILD" set spamassassin no
    [ -f /etc/mail/spamassassin.cf ] && mv /etc/mail/spamassassin.cf /etc/mail/spamassassin.cf.back
    "$DA_BUILD" clamav
}

function da_configure_exim() {
    mkdir -p /etc/exim.easy_spam_fighter/
    download "$GITHUB_SPFBL/directadmin.acl_check_recipient.pre.conf" /etc/exim.acl_check_recipient.pre.conf
    download "$GITHUB_SPFBL/directadmin.acl_check_dkim.conf" /etc/exim.easy_spam_fighter/check_dkim.conf
    download "$GITHUB_SPFBL/directadmin.acl_check_message.pre.conf" /etc/exim.acl_check_message.pre.conf
    [ -f /etc/exim.variables.conf.custom.bak-spfbl ] || cp -p /etc/exim.variables.conf.custom /etc/exim.variables.conf.custom.bak-spfbl 2>/dev/null
    [ -f /etc/exim.strings.conf.custom.bak-spfbl ] || cp -p /etc/exim.strings.conf.custom /etc/exim.strings.conf.custom.bak-spfbl 2>/dev/null
    # Exim must reach the clamd actually running: Exim runs as "mail".
    find_clamd
    # 2.14: never a socket that does not exist (TCP when clamd has none).
    clamd_av_target
    local current
    current=$(sed -n -E 's|^[[:space:]]*av_scanner[[:space:]]*=[[:space:]]*clamd:([^[:space:]]+).*|\1|p' /etc/exim.variables.conf.custom 2>/dev/null | tail -1)
    if [ -n "$current" ] && [ -S "$current" ]; then
        da_set_key /etc/exim.variables.conf.custom av_scanner "=" "clamd:$CLAMD_AV" keep
    else
        da_set_key /etc/exim.variables.conf.custom av_scanner "=" "clamd:$CLAMD_AV"
    fi
    if [ -n "$CLAMD_USER" ] && id "$CLAMD_USER" >/dev/null 2>&1; then
        usermod -aG mail "$CLAMD_USER"
    fi
    getent group virusgroup >/dev/null && usermod -aG virusgroup mail
    # Legacy spamd interface: every query now goes through the SPFBL client.
    da_unset_key /etc/exim.variables.conf.custom spamd_address
    # Frozen messages wait for "spfbl holding"; without this limit they never expire.
    da_set_key /etc/exim.variables.conf.custom timeout_frozen_after "=" "7d"
    da_set_key /etc/exim.strings.conf.custom RBL_DNS_LIST "==" ""
    # Custom variables only take effect after the Exim configuration is rebuilt.
    "$DA_BUILD" exim_conf
    da_restart_exim || exit 1
}

function da_uninstall() {
    # Disables ClamAV and enables the spam filters.
    "$DA_BUILD" set clamav no
    "$DA_BUILD" set clamav_exim no
    "$DA_BUILD" set proftpd_uploadscan no
    "$DA_BUILD" set pureftpd_uploadscan no
    "$DA_BUILD" set suhosin_php_uploadscan no
    "$DA_BUILD" set modsecurity_uploadscan no
    "$DA_BUILD" set easy_spam_fighter yes
    "$DA_BUILD" remove_clamav
    da_unset_key /etc/exim.variables.conf.custom spamd_address
    da_unset_key /etc/exim.variables.conf.custom av_scanner "clamd:"
    da_unset_key /etc/exim.variables.conf.custom timeout_frozen_after "7d"
    da_unset_key /etc/exim.strings.conf.custom RBL_DNS_LIST
    "$DA_BUILD" exim_conf
    "$DA_BUILD" proftpd
    "$DA_BUILD" clean
    "$DA_BUILD" php_ini
    "$DA_BUILD" rewrite_confs
    if [ -f /etc/mail/spamassassin.cf.back ]; then
        mv /etc/mail/spamassassin.cf.back /etc/mail/spamassassin.cf
        "$DA_BUILD" set spamassassin yes
        "$DA_BUILD" update
        "$DA_BUILD" spamassassin
    fi
    sigs_uninstall
    rm -f /etc/exim.acl_check_recipient.pre.conf
    rm -rf /etc/exim.easy_spam_fighter/
    rm -f /etc/exim.acl_check_message.pre.conf
    da_restart_exim
}

###########################################################################
# Pure Exim functions (Debian and Ubuntu)
###########################################################################

EXIM_SPFBL_DIR="/etc/exim4/spfbl"
EXIM_MACROS=""
EXIM_MACROS_SINGLE="/etc/exim4/exim4.conf.localmacros"
EXIM_MACROS_SPLIT="/etc/exim4/conf.d/main/000_localmacros"
# Outside /etc/exim4/conf.d: every file there becomes configuration.
EXIM_MACROS_BACKUP="/var/lib/spfbl/exim.localmacros.bak"
EXIM_MACROS_BACKUP_OLD="/etc/exim4/exim4.conf.localmacros.bak-spfbl"
EXIM_STATE="/var/lib/spfbl/irondome.state"
# A control panel owns exim4.conf.template: update-exim4.conf rebuilds
# config.autogenerated from it, so the ACL hooks and the filters that would
# run together with SPFBL are applied to the template itself.
EXIM_TEMPLATE="/etc/exim4/exim4.conf.template"
EXIM_TEMPLATE_BACKUP="/var/lib/spfbl/exim.template.bak"
# Panel that owns the template, set by select_mode. Empty without a panel.
EXIM_PANEL=""
EXIM_BIN=""

function exim_paths() {
    # Debian only reads exim4.conf.localmacros in the single configuration;
    # the split one (dc_use_split_config) reads conf.d/main/000_localmacros.
    if grep -qE "^dc_use_split_config=['\"]?true" /etc/exim4/update-exim4.conf.conf 2>/dev/null; then
        EXIM_MACROS="$EXIM_MACROS_SPLIT"
    else
        EXIM_MACROS="$EXIM_MACROS_SINGLE"
    fi
}

function state_get() {
    # Reads a value recorded by the first installation.
    [ -f "$EXIM_STATE" ] && sed -n "s/^$1=//p" "$EXIM_STATE" | tail -1
}

function state_set_once() {
    # Records the original state only once: reinstalls and updates
    # must not overwrite what the host had before SPFBL.
    mkdir -p "$(dirname "$EXIM_STATE")"
    touch "$EXIM_STATE"
    grep -q "^$1=" "$EXIM_STATE" || echo "$1=$2" >> "$EXIM_STATE"
}

function exim_value() {
    # Effective value of a main option in the current configuration.
    "$EXIM_BIN" -bP -n "$1" 2>/dev/null
}

function exim_macro() {
    # Effective value of a macro in the current configuration.
    "$EXIM_BIN" -bP macro "$1" 2>/dev/null | sed -n "s/^$1[[:space:]]*=[[:space:]]*//p"
}

function exim_check() {
    # Everything that can stop the installation is checked here,
    # before any change in the host.
    if [ "$DISTRO_FAMILY" != "debian" ] && [ "$DISTRO_FAMILY" != "ubuntu" ]; then
        fail "Pure Exim is only supported on Debian and Ubuntu for now."
    fi
    EXIM_BIN=$(command -v exim4 || command -v exim)
    [ -n "$EXIM_BIN" ] || fail "The Exim binary was not found."
    command -v update-exim4.conf >/dev/null || fail "The Debian Exim configuration (exim4-config) was not found."
    if [ -f /etc/exim4/exim4.conf ]; then
        # Hand-written configuration: update-exim4.conf and its macros are ignored.
        fail "The file /etc/exim4/exim4.conf replaces the Debian configuration and is not supported."
    fi
    # Exim 4.96 splits the ${run} arguments before the expansion, so the
    # single quotes of the ACLs are safe for any sender or recipient.
    # Older versions expand first: an apostrophe in a sender, recipient or
    # header breaks the single quotes, so their ACLs get ${quote:...}.
    local version major minor
    version=$("$EXIM_BIN" -bV 2>/dev/null | sed -n 's/^Exim version \([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p' | head -1)
    major=${version%%.*}
    minor=${version#*.}
    if [ -z "$version" ] || [ "$major" -lt 4 ] || { [ "$major" -eq 4 ] && [ "$minor" -lt 92 ]; }; then
        fail "Exim ${version:-unknown} found. SPFBL Irondome requires Exim 4.92 or newer."
    fi
    EXIM_LEGACY_RUN=""
    if [ "$major" -eq 4 ] && [ "$minor" -lt 96 ]; then
        EXIM_LEGACY_RUN="yes"
    fi
    echo "Exim version detected: $version"
    exim_paths
    echo "Exim macros file: $EXIM_MACROS"
    # An SPFBL integration made by hand would run together with this one.
    # The marks this installer leaves in the panel template are not manual:
    # without this, the second installation on a panel would always abort.
    local manual="" file
    for file in $(grep -rlis spfbl /etc/exim4/conf.d "$EXIM_TEMPLATE" 2>/dev/null); do
        [ "$file" = "$EXIM_MACROS" ] && continue
        if [ "$file" = "$EXIM_TEMPLATE" ] &&
           ! grep -i spfbl "$file" | grep -qvE "^(${EXIM_OFF_MARK}|# BEGIN SPFBL\$|# END SPFBL\$)"; then
            continue
        fi
        manual="$manual $file"
    done
    if [ -n "$manual" ]; then
        fail "A manual SPFBL integration was found in:${manual}. Remove it before installing."
    fi
    # Options and macros already defined by the admin are not overwritten.
    local name value
    for name in CHECK_RCPT_LOCAL_ACL_FILE CHECK_DATA_LOCAL_ACL_FILE; do
        value=$(exim_macro "$name")
        if [ -n "$value" ] && [[ $value != $EXIM_SPFBL_DIR/* ]]; then
            fail "The macro $name is already defined ($value). Installation aborted."
        fi
    done
    value=$(exim_value acl_smtp_dkim)
    if [ -n "$value" ] && [[ $value != $EXIM_SPFBL_DIR/* ]]; then
        fail "The option acl_smtp_dkim is already defined ($value). Installation aborted."
    fi
    # An av_scanner of the admin pointing to clamd is kept and used as it
    # is; any other scanner stops the installation.
    EXIM_AV_KEEP=""
    value=$(exim_value av_scanner)
    if [ "$(state_get AV_SCANNER)" = "present" ]; then
        EXIM_AV_KEEP="yes"
    elif [ -n "$value" ] && ! grep -q "^# BEGIN SPFBL" "$EXIM_MACROS" 2>/dev/null; then
        if [[ $value == clamd:* ]]; then
            EXIM_AV_KEEP="yes"
            echo "Keeping the av_scanner already defined: $value"
        else
            fail "The option av_scanner is already defined ($value). Installation aborted."
        fi
    fi
}

function exim_install_clamav() {
    # Content scanning (malware condition) only exists in the heavy daemon.
    local daemon
    for daemon in exim4-daemon-heavy exim4-daemon-light; do
        if dpkg -s "$daemon" 2>/dev/null | grep -q '^Status: install ok installed'; then
            state_set_once EXIM_DAEMON "$daemon"
            break
        fi
    done
    if [ "$(state_get EXIM_DAEMON)" != "exim4-daemon-heavy" ]; then
        pkg_install exim4-daemon-heavy
    fi
    "$EXIM_BIN" -bV | grep -q 'Content_Scanning' || fail "This Exim build has no content scanning support."
    # ClamAV from the distro packages.
    if dpkg -s clamav-daemon 2>/dev/null | grep -q '^Status: install ok installed'; then
        state_set_once CLAMAV_PACKAGES "present"
    else
        state_set_once CLAMAV_PACKAGES "installed"
        pkg_install clamav clamav-daemon clamav-freshclam
    fi
    # clamd reads the files that Exim unpacks in its spool.
    if id -nG clamav 2>/dev/null | grep -qw Debian-exim; then
        state_set_once CLAMAV_GROUP "present"
    else
        state_set_once CLAMAV_GROUP "added"
        usermod -aG Debian-exim clamav
    fi
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        # clamd only starts after the first database download.
        clamav_dbs_ready || clamav_fetch_dbs
        systemctl enable --now clamav-freshclam.service 2>/dev/null
        systemctl enable clamav-daemon.service 2>/dev/null
        systemctl restart clamav-daemon.service
    fi
}

function exim_remove_block() {
    # Removes the lines between the SPFBL markers.
    local file="$1"
    [ -f "$file" ] || return 0
    awk '/^# BEGIN SPFBL$/{skip=1} !skip{print} /^# END SPFBL$/{skip=0}' "$file" > "$file.tmp"
    cat "$file.tmp" > "$file" && rm -f "$file.tmp"
}

# Mark of a line that SPFBL disabled in the panel template. The prefix keeps
# the original line, so the uninstall gives it back exactly as it was.
EXIM_OFF_MARK='#SPFBL#'

function hestia_uncomment() {
    # Reactivates only what SPFBL disabled: a line the admin had commented
    # out with a plain "#" stays commented.
    [ -f "$1" ] && sed -i "s/^${EXIM_OFF_MARK}//" "$1"
}

function hestia_disable_stmt() {
    # Disables the whole ACL statement (the verb and every condition line)
    # that matches the pattern, optionally only inside one ACL. The match is
    # structural, never by message text, spacing or order, so it also works
    # on a template edited by hand. Idempotent.
    local file="$1" pattern="$2" acl="${3:-}"
    [ -f "$file" ] || return 0
    awk -v pat="$pattern" -v want="$acl" -v mark="$EXIM_OFF_MARK" '
        function flush(   i, hit) {
            if (n == 0) { return }
            hit = 0
            for (i = 1; i <= n; i++) { if (buf[i] ~ pat) { hit = 1 } }
            for (i = 1; i <= n; i++) {
                if (hit && (want == "" || acl == want) && index(buf[i], mark) != 1) {
                    print mark buf[i]
                } else {
                    print buf[i]
                }
            }
            n = 0
        }
        /^[A-Za-z_][A-Za-z0-9_]*:[ \t]*$/ {
            flush(); acl = substr($0, 1, index($0, ":") - 1); print; next
        }
        /^[ \t]*(\.ifdef|\.ifndef|\.elifdef|\.else|\.endif|\.include)/ || /^begin[ \t]/ {
            flush(); print; next
        }
        /^[ \t]*$/ { flush(); print; next }
        /^(#SPFBL#)?[ \t]*(accept|defer|deny|discard|drop|require|warn)([ \t]|$)/ {
            flush(); buf[++n] = $0; next
        }
        { if (n > 0) { buf[++n] = $0 } else { print } }
        END { flush() }
    ' "$file" > "$file.tmp" && cat "$file.tmp" > "$file" && rm -f "$file.tmp"
}

function hestia_disable_macro() {
    # Disables a macro definition in column 0 by name, whatever its value.
    [ -f "$1" ] && sed -i -E "/^${EXIM_OFF_MARK}/! s/^($2[[:space:]]*=.*)$/${EXIM_OFF_MARK}\1/" "$1"
}

function hestia_insert_hook() {
    # Inserts the hook before the last unconditional accept of the ACL.
    local file="$1" acl="$2" macro="$3"
    [ -f "$file" ] || return 0
    grep -qx "\.include $macro" "$file" && return 0
    awk -v acl="$acl" -v macro="$macro" '
        {
            line[NR] = $0
            if ($0 ~ /^[A-Za-z_][A-Za-z0-9_]*:[ \t]*$/) {
                inacl = (substr($0, 1, index($0, ":") - 1) == acl)
            } else if ($0 ~ /^begin[ \t]/) {
                inacl = 0
            } else if (inacl && $0 ~ /^[ \t]*accept[ \t]*$/) {
                last = NR
            }
        }
        END {
            for (i = 1; i <= NR; i++) {
                if (i == last) {
                    print "# BEGIN SPFBL"
                    print ".ifdef " macro
                    print ".include " macro
                    print ".endif"
                    print "# END SPFBL"
                }
                print line[i]
            }
        }' "$file" > "$file.tmp" && cat "$file.tmp" > "$file" && rm -f "$file.tmp"
}

function hestia_template_install() {
    # Irondome controls the whole filtering: any filter running beside it
    # rejects before the SPFBL false positive safeguard can apply. ClamAV and
    # av_scanner stay, because the SPFBL malware condition needs the scanner.
    local file="$1"
    [ -f "$file" ] || return 0
    exim_remove_block "$file"
    hestia_uncomment "$file"
    hestia_disable_macro "$file" 'SPAMASSASSIN'
    hestia_disable_stmt "$file" '^[ \t]*malware[ \t]*=' acl_check_data
    hestia_disable_stmt "$file" '^[ \t]*dnslists[ \t]*=' acl_check_rcpt
    hestia_disable_stmt "$file" 'mime_filename' acl_check_mime
    hestia_insert_hook "$file" acl_check_rcpt CHECK_RCPT_LOCAL_ACL_FILE
    hestia_insert_hook "$file" acl_check_data CHECK_DATA_LOCAL_ACL_FILE
}

function hestia_template_remove() {
    local file="$1"
    [ -f "$file" ] || return 0
    exim_remove_block "$file"
    hestia_uncomment "$file"
}

function exim_write_block() {
    local socket="$1"
    exim_remove_block "$EXIM_MACROS"
    {
        echo "# BEGIN SPFBL"
        echo "CHECK_RCPT_LOCAL_ACL_FILE = $EXIM_SPFBL_DIR/acl_check_rcpt.conf"
        echo "CHECK_DATA_LOCAL_ACL_FILE = $EXIM_SPFBL_DIR/acl_check_data.conf"
        echo "acl_smtp_dkim = $EXIM_SPFBL_DIR/acl_check_dkim.conf"
        # The av_scanner of the admin, when there is one, stays as it is.
        if [ "$(state_get AV_SCANNER)" != "present" ]; then
            echo "av_scanner = clamd:$socket"
        fi
        # Frozen messages wait for "spfbl holding"; without this limit they never expire.
        if [ "$(state_get FROZEN_OPTION)" = "added" ]; then
            echo "timeout_frozen_after = 7d"
        fi
        echo "# END SPFBL"
    } >> "$EXIM_MACROS"
}

function exim_restart() {
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl restart exim4.service
    else
        invoke-rc.d exim4 restart
    fi
}

function exim_rebuild() {
    # Generates the final configuration and checks it before the restart.
    update-exim4.conf && "$EXIM_BIN" -bV >/dev/null
}

function exim_quote_run() {
    # Exim older than 4.96 expands the ${run} command before splitting it:
    # each '...' argument becomes ${quote:...}, which gives one argument
    # whatever the content (apostrophes, double quotes, spaces). Only
    # inside the ${run{...}} commands; the rest of the ACL is not touched.
    local file
    for file in "$@"; do
        perl -0pi -e 's{(\$\{run\{)(.*?)(\}\{)}{my ($a, $b, $c) = ($1, $2, $3); $b =~ s/\x27([^\x27]*)\x27/\$\{quote:$1\}/g; "$a$b$c"}gse' "$file" \
            || fail "Could not adapt $file to this Exim version."
    done
}

function exim_configure() {
    download "$GITHUB_SPFBL/exim.acl_check_rcpt.conf" "$EXIM_SPFBL_DIR/acl_check_rcpt.conf"
    download "$GITHUB_SPFBL/exim.acl_check_data.conf" "$EXIM_SPFBL_DIR/acl_check_data.conf"
    download "$GITHUB_SPFBL/exim.acl_check_dkim.conf" "$EXIM_SPFBL_DIR/acl_check_dkim.conf"
    if [ "$EXIM_LEGACY_RUN" = "yes" ]; then
        echo 'Exim older than 4.96: ${run} arguments with ${quote:...}.'
        exim_quote_run "$EXIM_SPFBL_DIR"/acl_check_*.conf
    fi
    # Backup of the only Exim file touched by SPFBL, on the first installation.
    mkdir -p "$(dirname "$EXIM_MACROS_BACKUP")"
    if [ ! -f "$EXIM_MACROS_BACKUP" ] && [ -f "$EXIM_MACROS_BACKUP_OLD" ]; then
        mv "$EXIM_MACROS_BACKUP_OLD" "$EXIM_MACROS_BACKUP"
    fi
    # Older versions wrote the block in exim4.conf.localmacros even in the
    # split configuration, where it is not read.
    if [ "$EXIM_MACROS" != "$EXIM_MACROS_SINGLE" ]; then
        exim_remove_block "$EXIM_MACROS_SINGLE"
    fi
    if [ ! -f "$EXIM_MACROS_BACKUP" ]; then
        if [ -f "$EXIM_MACROS" ]; then
            cp -p "$EXIM_MACROS" "$EXIM_MACROS_BACKUP"
            state_set_once MACROS_FILE "present"
        else
            : > "$EXIM_MACROS_BACKUP"
            state_set_once MACROS_FILE "absent"
        fi
    fi
    # Only when the host has no limit for frozen messages.
    if [ -z "$(state_get FROZEN_OPTION)" ]; then
        local frozen
        frozen=$(exim_value timeout_frozen_after)
        if [ -z "$frozen" ] || [ "$frozen" = "0s" ]; then
            state_set_once FROZEN_OPTION "added"
        else
            state_set_once FROZEN_OPTION "present"
        fi
    fi
    if [ "$EXIM_AV_KEEP" = "yes" ]; then
        state_set_once AV_SCANNER "present"
    else
        state_set_once AV_SCANNER "added"
    fi
    # Panel template: backup once, then the transformation. It is idempotent
    # and self healing, so a panel upgrade that rewrites the template is
    # repaired by running this installer again.
    if [ "$EXIM_PANEL" = "hestia" ]; then
        mkdir -p "$(dirname "$EXIM_TEMPLATE_BACKUP")"
        [ -f "$EXIM_TEMPLATE_BACKUP" ] || cp -p "$EXIM_TEMPLATE" "$EXIM_TEMPLATE_BACKUP"
        hestia_template_install "$EXIM_TEMPLATE"
    fi
    find_clamd
    clamd_av_target
    exim_write_block "$CLAMD_AV"
    if ! exim_rebuild; then
        # Leaves Exim as it was before this installation.
        exim_remove_block "$EXIM_MACROS"
        [ "$EXIM_PANEL" = "hestia" ] && hestia_template_remove "$EXIM_TEMPLATE"
        rm -rf "$EXIM_SPFBL_DIR"
        exim_rebuild
        fail "The new Exim configuration is invalid. The previous configuration was kept."
    fi
    # The block must be active in the generated configuration.
    if [ "$(exim_value acl_smtp_dkim)" != "acl_smtp_dkim = $EXIM_SPFBL_DIR/acl_check_dkim.conf" ] &&
       [ "$(exim_value acl_smtp_dkim)" != "$EXIM_SPFBL_DIR/acl_check_dkim.conf" ]; then
        exim_remove_block "$EXIM_MACROS"
        [ "$EXIM_PANEL" = "hestia" ] && hestia_template_remove "$EXIM_TEMPLATE"
        rm -rf "$EXIM_SPFBL_DIR"
        exim_rebuild
        fail "The SPFBL block in $EXIM_MACROS was not loaded by the Exim configuration. The previous configuration was kept."
    fi
    exim_restart || fail "Exim could not be restarted."
}

function exim_uninstall() {
    EXIM_BIN=$(command -v exim4 || command -v exim)
    sigs_uninstall
    exim_paths
    if [ ! -f "$EXIM_MACROS_BACKUP" ] && [ -f "$EXIM_MACROS_BACKUP_OLD" ]; then
        mv "$EXIM_MACROS_BACKUP_OLD" "$EXIM_MACROS_BACKUP"
    fi
    # Configuration: only the SPFBL block and files.
    exim_remove_block "$EXIM_MACROS_SINGLE"
    exim_remove_block "$EXIM_MACROS"
    if [ "$(state_get MACROS_FILE)" = "absent" ] && [ -f "$EXIM_MACROS" ] && ! grep -q '[^[:space:]]' "$EXIM_MACROS"; then
        rm -f "$EXIM_MACROS"
    fi
    if [ -f "$EXIM_MACROS_BACKUP" ]; then
        if { [ -f "$EXIM_MACROS" ] && cmp -s "$EXIM_MACROS" "$EXIM_MACROS_BACKUP"; } ||
           { [ ! -f "$EXIM_MACROS" ] && [ ! -s "$EXIM_MACROS_BACKUP" ]; }; then
            rm -f "$EXIM_MACROS_BACKUP"
        else
            echo "WARNING: $EXIM_MACROS was changed after the SPFBL installation."
            echo "The original file was kept in $EXIM_MACROS_BACKUP."
        fi
    fi
    rm -rf "$EXIM_SPFBL_DIR"
    # Panel template: gives back only what SPFBL changed in it.
    if [ -f "$EXIM_TEMPLATE" ]; then
        hestia_template_remove "$EXIM_TEMPLATE"
        if [ -f "$EXIM_TEMPLATE_BACKUP" ]; then
            if cmp -s "$EXIM_TEMPLATE" "$EXIM_TEMPLATE_BACKUP"; then
                rm -f "$EXIM_TEMPLATE_BACKUP"
            else
                echo "WARNING: $EXIM_TEMPLATE was changed after the SPFBL installation."
                echo "The original file was kept in $EXIM_TEMPLATE_BACKUP."
            fi
        fi
    fi
    # Packages and groups, only when SPFBL changed them.
    if [ "$(state_get EXIM_DAEMON)" = "exim4-daemon-light" ]; then
        pkg_install exim4-daemon-light
    fi
    if [ "$(state_get CLAMAV_GROUP)" = "added" ]; then
        gpasswd -d clamav Debian-exim 2>/dev/null
    fi
    if [ "$(state_get CLAMAV_PACKAGES)" = "installed" ]; then
        NEEDRESTART_SUSPEND=1 DEBIAN_FRONTEND=noninteractive apt-get remove --yes clamav clamav-daemon clamav-freshclam
    fi
    rm -f "$EXIM_STATE"
    if [ -n "$EXIM_BIN" ]; then
        exim_rebuild || echo "WARNING: check the Exim configuration with update-exim4.conf." >&2
        exim_restart
    fi
}

###########################################################################
# Gateway functions: Exim on port 25 in front of the Postfix of a panel
###########################################################################

# Exim source compiled by this script. Check the latest release on
# https://www.exim.org and update both values together. 4.100.3 is the
# security release of November 2026: every older version is obsolete.
GW_EXIM_VERSION="4.100.3"
GW_EXIM_SHA256="7eb66eb6b66bbf521e4bc3e30df6e4d8d7773447853916c0e0b4f290ad2a8086"
GW_EXIM_URL="https://ftp.exim.org/pub/exim/exim4/exim-$GW_EXIM_VERSION.tar.xz"
# When a newer release comes out, the previous one moves to old/: the
# download tries this second address before giving up. The checksum is
# the same, so the source is still verified.
GW_EXIM_URL_OLD="https://ftp.exim.org/pub/exim/exim4/old/exim-$GW_EXIM_VERSION.tar.xz"

# Everything of the gateway lives in GW_DIR. Outside it there are only
# the user, the systemd links, the SPFBL block of master.cf and the
# group memberships needed to reach clamd.
GW_DIR="/opt/spfbl/exim"
GW_EXIM="$GW_DIR/bin/exim"
GW_USER="spfbl-exim"
GW_LOG_DIR="$GW_DIR/log"
GW_BACKUP_DIR="$GW_DIR/backup"
GW_VAR_DIR="$GW_DIR/var"
GW_UNIT_DIR="$GW_DIR/systemd"
GW_RELAY_SCRIPT="$GW_DIR/bin/spfbl-relay-hosts"
GW_MAINT_SCRIPT="$GW_DIR/bin/spfbl-exim-maint"
GW_GUARD_SCRIPT="$GW_DIR/bin/spfbl-postfix-guard"
GW_INBOUND_PORT="2525"
GW_LOCAL_PORT="2526"
POSTFIX_MASTER=""
# Layout of version 2.1, moved into GW_DIR by the update.
GW_OLD_UNIT="/etc/systemd/system/spfbl-exim.service"
GW_OLD_TLS_CRON="/etc/cron.hourly/spfbl-exim-tls"
GW_OLD_LOGROTATE="/etc/logrotate.d/spfbl-exim"
GW_OLD_LOG_DIR="/var/log/spfbl-exim"
GW_OLD_STATE="/var/lib/spfbl/irondome.state"

function port_owner() {
    # Names of all the processes listening on a TCP port: with postscreen,
    # port 25 lists postscreen first and master after it. Without -H and
    # without "pid=": old iproute2 (Ubuntu 14.04, CentOS 6/7) has neither.
    # netstat is the fallback where ss is missing.
    local names
    if command -v ss >/dev/null 2>&1; then
        names=$(ss -ltnp "( sport = :$1 )" 2>/dev/null | tail -n +2 | grep -oE '\("[^"]+",' | cut -d'"' -f2)
    fi
    if [ -z "$names" ] && command -v netstat >/dev/null 2>&1; then
        names=$(netstat -ltnp 2>/dev/null | awk -v p=":$1" '$4 ~ p"$" {n = split($7, a, "/"); if (n > 1) print a[2]}')
    fi
    echo "$names" | sed '/^$/d' | sort -u | tr '\n' ' '
}

function port_listening() {
    # Waits up to 10 seconds for an SMTP banner on 127.0.0.1.
    local port="$1" try banner
    for try in $(seq 1 10); do
        banner=$(timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/$port && head -1 <&3" 2>/dev/null)
        [[ $banner == 220* ]] && return 0
        sleep 1
    done
    return 1
}

###########################################################################
# Gateway backend: Stalwart in a Docker Compose project (2.20)
###########################################################################
#
# The same Exim gateway of the Postfix panels, in front of a Stalwart
# container. Docker publishes the port 25 of the container only on
# 127.0.0.1:GW_INBOUND_PORT (one line of a Compose file changes, with the
# original kept in a comment of the same line) and Exim takes port 25 of
# the host. Ports 465, 587 and 993 stay with Stalwart, untouched.
#
# Stalwart then sees every message of port 25 coming from the address of
# the Docker bridge, so its SPF, reverse DNS and DMARC verifications are
# turned off, and its spam filter too: SPFBL does these checks before, and
# two filters in a row would conflict (required condition of the Irondome).
# The bridge address also enters the allowed IP list of Stalwart, or its
# automatic ban would block the gateway after some unknown recipients.
# These settings live in the Stalwart database and are changed through
# its management API (JMAP, objects SenderAuth, MtaStageData and
# AllowedIp), with the administrator password asked on the terminal and
# kept only in memory. The original values are saved in STW_SETTINGS_DIR
# and put back by rollback and uninstall.

# "postfix" (panels) or "stalwart". Set by select_mode and detect_installed.
GW_BACKEND="postfix"
STW_CONTAINER=""
STW_PROJECT=""
STW_SERVICE=""
STW_WORKDIR=""
STW_FILES=""
STW_ENVFILE=""
STW_IP=""
STW_GATEWAYS=""
STW_VERSION=""
STW_PORT_FILE=""
STW_HOSTNAME=""
STW_SIZE_LIMIT=""
# curl configuration line with the administrator credentials: memory only.
STW_AUTH=""
STW_APPLIED_NOW=false
STW_SETTINGS_DIR="$GW_DIR/etc/stalwart"
# Comment that marks the changed line of the Compose file and keeps the original.
STW_MARK="# SPFBL Irondome gateway, was:"
# Short syntax of a published port 25: 25:25, 0.0.0.0:25:25 or [::]:25:25,
# with or without quotes and /tcp.
STW_CLOSE_RE='^([[:space:]]*-[[:space:]]*)(["'"'"']?((0\.0\.0\.0|\[::\]):)?25:25(/tcp)?["'"'"']?)[[:space:]]*$'

function gw_backend_name() {
    # Name of the mail server behind the gateway, for the messages.
    if [ "$GW_BACKEND" = "stalwart" ]; then echo "Stalwart"; else echo "Postfix"; fi
}

function gw_hostname() {
    # Host name of the mail server behind the gateway.
    if [ "$GW_BACKEND" = "stalwart" ]; then
        echo "${STW_HOSTNAME:-$(state_get STW_HOSTNAME)}"
    else
        postconf -h myhostname 2>/dev/null
    fi
}

function stw_state_set() {
    # Records a value that may change (state_set_once keeps the first one).
    mkdir -p "$(dirname "$EXIM_STATE")"
    touch "$EXIM_STATE"
    grep -v "^$1=" "$EXIM_STATE" > "$EXIM_STATE.tmp"
    echo "$1=$2" >> "$EXIM_STATE.tmp"
    cat "$EXIM_STATE.tmp" > "$EXIM_STATE"
    rm -f "$EXIM_STATE.tmp"
}

function stw_label() {
    docker inspect -f "{{index .Config.Labels \"$1\"}}" "$STW_CONTAINER" 2>/dev/null
}

function stw_find() {
    # The running Stalwart container that publishes its port 25 (on any
    # host address and port), its Compose project and its addresses.
    STW_CONTAINER=""
    command -v docker >/dev/null 2>&1 || return 1
    local id image ip gw
    for id in $(docker ps -q 2>/dev/null); do
        image=$(docker inspect -f '{{.Config.Image}}' "$id" 2>/dev/null)
        [[ ${image,,} == *stalwart* ]] || continue
        [ -n "$(docker port "$id" 25/tcp 2>/dev/null)" ] || continue
        STW_CONTAINER=$(docker inspect -f '{{.Name}}' "$id" 2>/dev/null | sed 's|^/||')
        break
    done
    [ -n "$STW_CONTAINER" ] || return 1
    STW_PROJECT=$(stw_label com.docker.compose.project)
    STW_SERVICE=$(stw_label com.docker.compose.service)
    STW_WORKDIR=$(stw_label com.docker.compose.project.working_dir)
    STW_FILES=$(stw_label com.docker.compose.project.config_files)
    STW_ENVFILE=$(stw_label com.docker.compose.project.environment_file)
    STW_IP=""
    STW_GATEWAYS=""
    # Only the networks with a gateway: the host reaches the container
    # through them, and the container sees the host as that gateway.
    while read -r ip gw; do
        [[ $gw =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
        [ -z "$STW_IP" ] && STW_IP="$ip"
        STW_GATEWAYS="$STW_GATEWAYS $gw"
    done < <(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{.Gateway}}{{println}}{{end}}' "$STW_CONTAINER" 2>/dev/null)
    STW_GATEWAYS=${STW_GATEWAYS# }
    STW_VERSION=$(docker exec "$STW_CONTAINER" stalwart --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)
    return 0
}

function stw_compose() {
    # docker compose on the project of the container, with the same files.
    local args=() files file
    IFS=',' read -r -a files <<< "$STW_FILES"
    for file in "${files[@]}"; do
        args+=(-f "$file")
    done
    [ -n "$STW_ENVFILE" ] && [ -f "$STW_ENVFILE" ] && args+=(--env-file "$STW_ENVFILE")
    ( cd "$STW_WORKDIR" 2>/dev/null; docker compose -p "$STW_PROJECT" "${args[@]}" "$@" )
}

function stw_published() {
    # True when the project publishes the host port $1.
    stw_compose config 2>/dev/null | grep -Eq "^[[:space:]]*published:[[:space:]]*\"?$1\"?[[:space:]]*\$"
}

function stw_requirements() {
    # Requirements of the Stalwart installation, for the detection.
    # Validated with Stalwart 1.2.3 in Docker Compose on Ubuntu 24.04 (16/12/2026).
    UNSUPPORTED_REASON=""
    if [ -z "$STW_PROJECT" ] || [ -z "$STW_SERVICE" ] || [ -z "$STW_FILES" ]; then
        UNSUPPORTED_REASON="the Stalwart container is not managed by Docker Compose"
    elif ! docker compose version >/dev/null 2>&1; then
        UNSUPPORTED_REASON="the Docker Compose plugin (docker compose) was not found"
    elif ! stw_compose config >/dev/null 2>&1; then
        UNSUPPORTED_REASON="docker compose could not read the project $STW_PROJECT"
    elif [ -z "$STW_VERSION" ] || [ "${STW_VERSION%%.*}" -lt 1 ]; then
        UNSUPPORTED_REASON="the Stalwart installation requires Stalwart 1.0 or newer"
    elif [ -z "$STW_IP" ]; then
        UNSUPPORTED_REASON="the address of the Stalwart container was not found"
    fi
    [ -z "$UNSUPPORTED_REASON" ]
}

function stw_port_file() {
    # The Compose file with the port 25 mapping, original or already changed.
    STW_PORT_FILE=""
    local files file
    IFS=',' read -r -a files <<< "$STW_FILES"
    for file in "${files[@]}"; do
        [ -f "$file" ] || continue
        if grep -qF "$STW_MARK" "$file" || grep -Eq "$STW_CLOSE_RE" "$file"; then
            STW_PORT_FILE="$file"
            return 0
        fi
    done
    return 1
}

function stw_ports_edit() {
    # "close": the port 25 line of the file $2 becomes 127.0.0.1:GW_INBOUND_PORT,
    # with the original kept after STW_MARK. "open": the original comes back.
    # The file is rewritten in place: owner, mode and inode stay.
    local file="$2" temp
    temp=$(mktemp) || return 1
    if [ "$1" = "close" ]; then
        sed -E "s~$STW_CLOSE_RE~\\1\"127.0.0.1:$GW_INBOUND_PORT:25\" $STW_MARK \\2~" "$file" > "$temp"
    else
        sed -E "s~^([[:space:]]*-[[:space:]]*)\"127\\.0\\.0\\.1:[0-9]+:25\" $STW_MARK (.*)\$~\\1\\2~" "$file" > "$temp"
    fi
    if [ -s "$temp" ]; then
        cat "$temp" > "$file"
        rm -f "$temp"
        return 0
    fi
    rm -f "$temp"
    return 1
}

function stw_closed() {
    # The Compose file already gives port 25 to the gateway.
    [ -n "$STW_PORT_FILE" ] && grep -qF "$STW_MARK" "$STW_PORT_FILE"
}

function stw_recreate() {
    # Recreates only the Stalwart container, with the current Compose files.
    local try
    stw_compose up -d --no-deps "$STW_SERVICE" || return 1
    for try in $(seq 1 30); do
        stw_find && [ -n "$STW_IP" ] && return 0
        sleep 1
    done
    return 1
}

function stw_url() {
    # Management API: the HTTP listener of the container, through the bridge.
    echo "${STALWART_URL:-http://$STW_IP:8080}"
}

function stw_wait_http() {
    # Waits up to 60 seconds for the management API after a restart.
    local try code
    for try in $(seq 1 30); do
        code=$(curl -s -o /dev/null -w '%{http_code}' -m 5 "$(stw_url)/jmap/session" 2>/dev/null)
        [ -n "$code" ] && [ "$code" != "000" ] && return 0
        sleep 2
    done
    return 1
}

function stw_jmap() {
    # One JMAP call to the management API: method $1 with the arguments $2
    # (JSON). Prints the arguments of the answer; fails on any error.
    local body out
    body=$(jq -cn --arg m "$1" --argjson a "$2" \
        '{using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],methodCalls:[[$m,$a,"c1"]]}') || return 1
    out=$(curl -s -m 30 -K /dev/fd/3 -H 'Content-Type: application/json' -d "$body" "$(stw_url)/jmap/" 3<<< "$STW_AUTH") || return 1
    [ "$(jq -r '.methodResponses[0][0] // "error"' <<< "$out" 2>/dev/null)" = "$1" ] || return 1
    jq -c '.methodResponses[0][1]' <<< "$out"
}

function stw_auth() {
    # Administrator of Stalwart, for its management API. The password is
    # asked on the terminal (or comes from the environment), kept only in
    # memory and never written anywhere. Two attempts at most: failed
    # logins count for the automatic ban of Stalwart. With STW_AUTH_SOFT=1
    # a failure only returns 1.
    [ -n "$STW_AUTH" ] && return 0
    local user="$STALWART_ADMIN_USER" pass="$STALWART_ADMIN_PASSWORD" try
    stw_wait_http
    for try in 1 2; do
        if [ -z "$pass" ]; then
            if ! (exec < /dev/tty) 2> /dev/null; then
                echo "No terminal to ask for the Stalwart administrator password. Run again with"
                echo "STALWART_ADMIN_USER=... and STALWART_ADMIN_PASSWORD=... in the environment."
                [ "$STW_AUTH_SOFT" = "1" ] && return 1
                fail "The Stalwart administrator could not be authenticated."
            fi
            if [ "$try" = "1" ] && [ "$STW_AUTH_SOFT" = "1" ]; then
                # Restoration (uninstall or rollback): the password turns
                # the checks back on, so the text of the installation
                # ("are turned off") would mislead here.
                echo "The Stalwart administrator password is needed to put its settings back"
                echo "as they were before the gateway: SPF, reverse DNS and DMARC verification,"
                echo "the spam filter and the list of allowed addresses."
                echo "The password is used only now and is not stored."
            elif [ "$try" = "1" ]; then
                echo "The gateway needs to change settings of Stalwart through its management API:"
                echo "SPF, reverse DNS and DMARC verification and the spam filter are turned off"
                echo "(SPFBL does these checks before), and the gateway address is allowed."
                echo "The password is used only now and is not stored."
            fi
            read -r -p "Stalwart administrator user [admin]: " user < /dev/tty
            read -rs -p "Stalwart administrator password (Enter to cancel): " pass < /dev/tty
            echo ""
            [ -n "$pass" ] || break
        fi
        STW_AUTH="user = \"$(printf '%s' "${user:-admin}:$pass" | sed 's/\\/\\\\/g; s/"/\\"/g')\""
        if [ "$(stw_jmap x:SystemSettings/get '{"ids":["singleton"]}' | jq -r '.list[0].id // empty' 2>/dev/null)" = "singleton" ]; then
            return 0
        fi
        STW_AUTH=""
        pass=""
        echo "Stalwart did not accept these credentials at $(stw_url)."
        [ -n "$STALWART_ADMIN_PASSWORD" ] && break
    done
    [ "$STW_AUTH_SOFT" = "1" ] && return 1
    fail "The Stalwart administrator could not be authenticated. Nothing was changed."
}

function stw_reload() {
    # Stalwart only applies the allowed IP list after a reload.
    local type
    for type in ReloadSettings ReloadBlockedIps; do
        stw_jmap x:Action/set "{\"create\":{\"a\":{\"@type\":\"$type\"}}}" >/dev/null ||
            echo "WARNING: Stalwart did not confirm the $type action; a restart of the container applies the settings."
    done
}

function stw_settings_apply() {
    # Turns off the checks of Stalwart that the gateway replaces and allows
    # the gateway addresses. The original values are saved only once.
    local dir="$STW_SETTINGS_DIR" sender stage out off='{"match":{},"else":"disable"}' gw id
    mkdir -p "$dir"
    chmod 700 "$dir"
    sender=$(stw_jmap x:SenderAuth/get '{"ids":["singleton"]}' |
        jq -c '.list[0] | {spfEhloVerify,spfFromVerify,reverseIpVerify,dmarcVerify}' 2>/dev/null)
    stage=$(stw_jmap x:MtaStageData/get '{"ids":["singleton"]}' |
        jq -c '.list[0] | {enableSpamFilter}' 2>/dev/null)
    if ! jq -e 'all(.[]; type == "object")' <<< "$sender" >/dev/null 2>&1 ||
            ! jq -e 'all(.[]; type == "object")' <<< "$stage" >/dev/null 2>&1; then
        fail "The Stalwart settings (SenderAuth and MtaStageData) could not be read. Nothing was changed."
    fi
    [ -s "$dir/sender-auth.json" ] || echo "$sender" > "$dir/sender-auth.json"
    [ -s "$dir/mta-stage-data.json" ] || echo "$stage" > "$dir/mta-stage-data.json"
    STW_APPLIED_NOW=true
    out=$(stw_jmap x:SenderAuth/set "{\"update\":{\"singleton\":{\"spfEhloVerify\":$off,\"spfFromVerify\":$off,\"reverseIpVerify\":$off,\"dmarcVerify\":$off}}}")
    if ! jq -e '.updated | has("singleton")' <<< "$out" >/dev/null 2>&1; then
        stw_settings_restore
        fail "Stalwart did not accept the SenderAuth change. Nothing else was changed."
    fi
    out=$(stw_jmap x:MtaStageData/set '{"update":{"singleton":{"enableSpamFilter":{"match":{},"else":"false"}}}}')
    if ! jq -e '.updated | has("singleton")' <<< "$out" >/dev/null 2>&1; then
        stw_settings_restore
        fail "Stalwart did not accept the MtaStageData change. Nothing else was changed."
    fi
    for gw in $STW_GATEWAYS; do
        id=$(stw_jmap x:AllowedIp/get '{"ids":null}' |
            jq -r --arg a "$gw" '.list[] | select(.address == $a or .address == ($a + "/32")) | .id' 2>/dev/null | head -1)
        [ -n "$id" ] && continue
        out=$(stw_jmap x:AllowedIp/set "$(jq -cn --arg a "$gw" '{create:{spfbl:{address:$a,reason:"SPFBL Irondome gateway"}}}')")
        id=$(jq -r '.created.spfbl.id // empty' <<< "$out" 2>/dev/null)
        if [ -z "$id" ]; then
            stw_settings_restore
            fail "Stalwart did not accept $gw in its allowed IP list. Nothing else was changed."
        fi
        echo "$id" >> "$dir/allowed-ip.ids"
    done
    stw_reload
    stw_state_set STW_SETTINGS applied
    echo "Stalwart settings changed: SPF, reverse DNS and DMARC verification and the spam filter"
    echo "are off (SPFBL does these checks before); allowed IP: $STW_GATEWAYS."
}

function stw_settings_restore() {
    # Puts back the values saved by stw_settings_apply. Needs STW_AUTH.
    local dir="$STW_SETTINGS_DIR" out ok=true
    if [ -s "$dir/sender-auth.json" ]; then
        out=$(stw_jmap x:SenderAuth/set "{\"update\":{\"singleton\":$(cat "$dir/sender-auth.json")}}")
        jq -e '.updated | has("singleton")' <<< "$out" >/dev/null 2>&1 || ok=false
    fi
    if [ -s "$dir/mta-stage-data.json" ]; then
        out=$(stw_jmap x:MtaStageData/set "{\"update\":{\"singleton\":$(cat "$dir/mta-stage-data.json")}}")
        jq -e '.updated | has("singleton")' <<< "$out" >/dev/null 2>&1 || ok=false
    fi
    if [ -s "$dir/allowed-ip.ids" ]; then
        stw_jmap x:AllowedIp/set "$(jq -R . "$dir/allowed-ip.ids" | jq -cs '{destroy:.}')" >/dev/null || ok=false
    fi
    if ! $ok; then
        echo "WARNING: Stalwart did not accept all the original settings back. The values are in $dir."
        return 1
    fi
    stw_reload
    rm -f "$dir/sender-auth.json" "$dir/mta-stage-data.json" "$dir/allowed-ip.ids"
    [ -f "$EXIM_STATE" ] && stw_state_set STW_SETTINGS restored
    echo "Stalwart settings restored: SPF, reverse DNS, DMARC, spam filter and allowed IP list as before."
    return 0
}

function stw_settings_back() {
    # rollback and uninstall: the original settings come back when the
    # administrator can authenticate; otherwise only the instructions.
    [ "$(state_get STW_SETTINGS)" = "applied" ] || return 0
    echo "Port 25 is with Stalwart again, but its SPF, reverse DNS and DMARC verification"
    echo "and its spam filter are still off, as the gateway needs."
    if STW_AUTH_SOFT=1 stw_auth && stw_settings_restore; then
        return 0
    fi
    echo "WARNING: the Stalwart settings were NOT restored. Original values:"
    cat "$STW_SETTINGS_DIR/sender-auth.json" "$STW_SETTINGS_DIR/mta-stage-data.json" 2>/dev/null
    echo "Put them back in the Stalwart administration (Settings, MTA: Sender Authentication"
    echo "and DATA Stage) and remove the allowed IP $STW_GATEWAYS (\"SPFBL Irondome gateway\")."
    return 1
}

function stw_banner() {
    # Host name in the SMTP greeting of the container.
    timeout 5 bash -c "exec 3<>/dev/tcp/$STW_IP/25 && head -1 <&3" 2>/dev/null | tr -d '\r' | awk '$1 == "220" {print tolower($2)}'
}

function stw_auth_port25() {
    # True when Stalwart offers AUTH on port 25 without TLS.
    (
        exec 3<>"/dev/tcp/$STW_IP/25" || exit 1
        gw_smtp_reply >/dev/null
        printf 'EHLO spfbl-test.localhost\r\n' >&3
        local line found=1
        while IFS= read -r -t 10 line <&3; do
            line=${line%$'\r'}
            [[ $line =~ ^250[\ -]AUTH ]] && found=0
            [[ $line =~ ^[0-9]{3}- ]] || break
        done
        printf 'QUIT\r\n' >&3
        exit $found
    ) 2>/dev/null
}

function stw_check() {
    # Everything that can stop the installation is checked here,
    # before any change in the host.
    case "$DISTRO_FAMILY" in
        debian|ubuntu|rhel) ;;
        *) fail "The SPFBL gateway is only supported on Debian, Ubuntu and the RHEL family." ;;
    esac
    command -v systemctl >/dev/null || fail "The SPFBL gateway needs systemd."
    command -v ss >/dev/null || pkg_install iproute2 2>/dev/null || pkg_install iproute
    command -v jq >/dev/null || pkg_install jq
    command -v jq >/dev/null || fail "The jq command is needed for the Stalwart management API and could not be installed."
    stw_find || fail "The Stalwart container was not found running. Start it and run again."
    stw_requirements || fail "The Irondome cannot be installed here: $UNSUPPORTED_REASON."
    [ -n "$GW_EXIM_SHA256" ] || fail "The checksum of the Exim source is not defined in this script."
    gw_state_file
    # A single internal port: Stalwart has no separate service for this host.
    GW_LOCAL_PORT="$GW_INBOUND_PORT"
    stw_port_file || fail "The port 25 mapping (\"25:25\") was not found in the Compose files of $STW_PROJECT: $STW_FILES"
    if ! stw_closed; then
        [[ $(port_owner 25) == *docker-proxy* ]] || fail "Docker is not publishing port 25 for Stalwart. Installation aborted."
        [ -z "$(port_owner "$GW_INBOUND_PORT")" ] || fail "The port $GW_INBOUND_PORT is already in use. Installation aborted."
        if stw_auth_port25 && [ "$SPFBL_SASL_PORT25" != "none" ]; then
            echo "Stalwart offers authentication (AUTH) on port 25, and the SPFBL gateway does not."
            echo "Mail clients that send through port 25 with a password must move to 587 or 465."
            fail "When nobody authenticates on port 25 anymore, run again with SPFBL_SASL_PORT25=none."
        fi
    fi
    STW_HOSTNAME=$(stw_banner)
    [ -n "$STW_HOSTNAME" ] || STW_HOSTNAME=$(state_get STW_HOSTNAME)
    [[ $STW_HOSTNAME == *.* ]] || fail "The host name of Stalwart could not be read from its SMTP greeting on $STW_IP:25."
    STW_SIZE_LIMIT=$(state_get STW_SIZE_LIMIT)
    # The administrator is only needed while the settings are not applied.
    if [ "$(state_get STW_SETTINGS)" != "applied" ]; then
        stw_auth
        STW_SIZE_LIMIT=$(stw_jmap x:MtaStageData/get '{"ids":["singleton"]}' | jq -r '.list[0].maxMessageSize.else // empty' 2>/dev/null)
    fi
    [[ $STW_SIZE_LIMIT =~ ^[0-9]+$ ]] || STW_SIZE_LIMIT=104857600
    gw_check_tls
    gw_check_monit
    return 0
}

function stw_persist() {
    # Values of the check, recorded once GW_DIR exists.
    stw_state_set GW_BACKEND stalwart
    stw_state_set STW_HOSTNAME "$STW_HOSTNAME"
    stw_state_set STW_SIZE_LIMIT "$STW_SIZE_LIMIT"
}

function stw_relay_script() {
    # Only this host sends through the gateway: Stalwart has no networks
    # with relay by address, its users authenticate on 587 and 465.
    cat > "$GW_RELAY_SCRIPT" <<'EOF'
#!/bin/bash
# SPFBL gateway: hosts that send through the gateway (Stalwart backend).
# Written by spfbl.irondome.sh. Exim runs it as its own user.
printf '%s' "<; 127.0.0.1 ; ::1"
EOF
    chmod 755 "$GW_RELAY_SCRIPT"
    rm -f "$GW_VAR_DIR/relay_hosts" "$GW_VAR_DIR/relay_hosts.stamp"
}

function stw_guard_script() {
    # Guard of the Compose file: a deploy may write the port 25 mapping
    # back. With "25:25" again, Docker cannot bind port 25 (it belongs to
    # Exim) and the recreated container does not start. A systemd path
    # unit runs this script on every change of the file; the hourly
    # maintenance runs it too. A container stopped on purpose is not
    # started: only one created with the public port 25 is recreated.
    {
        echo "#!/bin/bash"
        echo "# SPFBL gateway guard of the Compose port mapping of Stalwart. Written by spfbl.irondome.sh."
        printf 'STW_PORT_FILE=%q\n' "$STW_PORT_FILE"
        printf 'STW_PROJECT=%q\n' "$STW_PROJECT"
        printf 'STW_SERVICE=%q\n' "$STW_SERVICE"
        printf 'STW_WORKDIR=%q\n' "$STW_WORKDIR"
        printf 'STW_FILES=%q\n' "$STW_FILES"
        printf 'STW_ENVFILE=%q\n' "$STW_ENVFILE"
        printf 'STW_MARK=%q\n' "$STW_MARK"
        printf 'STW_CLOSE_RE=%q\n' "$STW_CLOSE_RE"
        printf 'GW_INBOUND_PORT=%q\n' "$GW_INBOUND_PORT"
        declare -f stw_compose stw_ports_edit
        cat <<'EOF'
# Only while the gateway owns port 25 (switched and not rolled back).
systemctl is-enabled --quiet spfbl-exim.service 2>/dev/null || exit 0
[ -f "$STW_PORT_FILE" ] || exit 0
exec 9>/run/spfbl-postfix-guard.lock
flock -w 30 9 || exit 0
if ! grep -qF "$STW_MARK" "$STW_PORT_FILE" && grep -Eq "$STW_CLOSE_RE" "$STW_PORT_FILE"; then
    logger -t spfbl-gateway "$STW_PORT_FILE was rewritten: applying the gateway port mapping again."
    cp -p "$STW_PORT_FILE" "$STW_PORT_FILE.rewritten-spfbl"
    stw_ports_edit close "$STW_PORT_FILE"
fi
grep -qF "$STW_MARK" "$STW_PORT_FILE" || exit 0
id=$(stw_compose ps -a -q "$STW_SERVICE" 2>/dev/null | head -1)
[ -n "$id" ] || exit 0
if docker inspect -f '{{json (index .HostConfig.PortBindings "25/tcp")}}' "$id" 2>/dev/null | grep -q '"HostPort":"25"'; then
    logger -t spfbl-gateway "the Stalwart container was created with the public port 25: recreating it behind the gateway."
    if stw_compose up -d --no-deps "$STW_SERVICE" >/dev/null 2>&1; then
        logger -t spfbl-gateway "Stalwart container recreated on 127.0.0.1:$GW_INBOUND_PORT."
    else
        logger -t spfbl-gateway "the Stalwart container could not be recreated: run docker compose up for $STW_SERVICE."
    fi
fi
EOF
    } > "$GW_GUARD_SCRIPT"
    chmod 755 "$GW_GUARD_SCRIPT"
}

function stw_test() {
    # Stalwart must refuse the relay for the gateway address. Before the
    # switch the container is reached through the bridge, with the same
    # source address the gateway will have. Nothing is delivered.
    local reply target="$STW_IP:25"
    if stw_closed && [[ $(port_owner "$GW_INBOUND_PORT") == *docker-proxy* ]]; then
        target="$GW_INBOUND_PORT"
    fi
    reply=$(gw_smtp_rcpt "$target" spfbl-relay-test@example.com)
    [[ $reply == 5* || $reply == 4* ]] ||
        gw_abort "Relay test failed: Stalwart accepted mail for example.com from the gateway address ($reply)."
    # No local recipient test: the host name of Stalwart is usually not
    # one of its mail domains ("Relay not allowed" for postmaster@host).
    echo "Stalwart test passed: relay closed for the gateway address."
}

function stw_open() {
    # The original port 25 mapping comes back and the container is recreated.
    local try
    if stw_closed; then
        stw_ports_edit open "$STW_PORT_FILE" || return 1
        stw_closed && return 1
        echo "Recreating the Stalwart container with its original port 25 (a few seconds without mail service)."
        stw_recreate || return 1
    fi
    for try in $(seq 1 20); do
        [[ $(port_owner 25) == *docker-proxy* ]] && return 0
        sleep 1
    done
    return 1
}

function stw_abort() {
    # Something failed: Stalwart gets port 25 back, as before the gateway.
    gw_stop_exim
    if stw_open; then
        if $STW_APPLIED_NOW; then
            stw_wait_http
            stw_settings_restore
        fi
        fail "$1 Stalwart was put back on port 25, as before the gateway."
    fi
    fail "$1 Stalwart could NOT be put back on port 25: check $STW_PORT_FILE and run \"docker compose up -d\" for $STW_SERVICE."
}

function stw_switch() {
    # Stalwart leaves port 25 of the host and Exim takes it. If anything
    # fails, Stalwart gets port 25 back.
    local v6=false try result
    gw_port25_v6 && v6=true
    if [ "$(state_get STW_SETTINGS)" != "applied" ]; then
        stw_settings_apply
    fi
    if ! stw_closed; then
        # No copy of the file in GW_BACKUP_DIR: that directory is only for
        # held messages (uninstall keeps GW_DIR when it is not empty), and
        # the changed line itself keeps the original after STW_MARK.
        stw_ports_edit close "$STW_PORT_FILE" || stw_abort "The file $STW_PORT_FILE could not be changed."
        if ! stw_closed || stw_published 25 || ! stw_published "$GW_INBOUND_PORT"; then
            stw_abort "The port 25 mapping of $STW_PORT_FILE could not be changed."
        fi
        echo "Recreating the Stalwart container with port 25 on 127.0.0.1:$GW_INBOUND_PORT (a few seconds without mail service)."
        stw_recreate || stw_abort "Docker Compose could not recreate the Stalwart container."
        for try in $(seq 1 15); do
            [ -z "$(port_owner 25)" ] && break
            sleep 1
        done
        [[ $(port_owner 25) == *docker-proxy* ]] && stw_abort "Docker did not leave port 25."
    fi
    port_listening "$GW_INBOUND_PORT" || stw_abort "Stalwart did not answer on 127.0.0.1:$GW_INBOUND_PORT."
    systemctl enable spfbl-exim.service >/dev/null 2>&1
    systemctl restart spfbl-exim.service
    if ! port_listening 25 || [[ $(port_owner 25) != *exim* ]]; then
        journalctl -u spfbl-exim.service -n 10 --no-pager 2>/dev/null
        stw_abort "Exim could not take port 25."
    fi
    if $v6 && ! gw_port25_v6; then
        stw_abort "Exim is not listening on port 25 over IPv6, as Docker was."
    fi
    # Exim asks Stalwart about the recipient and refuses the relay.
    # The fake session comes from a documentation IP.
    result=$(printf 'EHLO test.spfbl.net\r\nMAIL FROM:<>\r\nRCPT TO:<spfbl-relay-test@example.com>\r\nQUIT\r\n' |
        "$GW_EXIM" -bhc 192.0.2.1 2>/dev/null | grep -E '^[0-9]{3}[ -]' | tail -3)
    if echo "$result" | grep -q '^250 Accepted'; then
        stw_abort "Relay test failed: the gateway accepted mail for example.com."
    elif ! echo "$result" | grep -q 'Callout verification failed'; then
        echo "$result"
        stw_abort "The gateway could not check recipients through Stalwart on port $GW_INBOUND_PORT."
    fi
    echo "Port 25: Exim gateway. Stalwart: 127.0.0.1:$GW_INBOUND_PORT. Ports 465, 587 and 993: Stalwart, as before."
    echo "Port 25 through the public addresses of $(gw_hostname):"
    gw_public_check
}

function stw_rollback() {
    # Stalwart gets port 25 back at once. With the administrator password,
    # its original settings come back too.
    gw_state_file
    GW_LOCAL_PORT="$GW_INBOUND_PORT"
    gw_installed || fail "The SPFBL gateway is not installed."
    stw_find || fail "The Stalwart container was not found running. Start it and run again."
    stw_port_file || fail "The port 25 mapping was not found in the Compose files of $STW_PROJECT: $STW_FILES"
    gw_stop_exim
    stw_open || fail "Stalwart is not on port 25. Check $STW_PORT_FILE and run \"docker compose up -d\" for $STW_SERVICE."
    echo "Port 25: Stalwart again. The gateway is stopped; run \"$0 switch\" to go forward."
    local queued
    queued=$("$GW_EXIM" -bpc 2>/dev/null)
    [ "${queued:-0}" -gt 0 ] && echo "WARNING: $queued messages wait in the gateway queue; they go out on the next switch."
    stw_wait_http
    stw_settings_back || echo "To try again: $0 rollback"
    return 0
}

function stw_notes() {
    echo ""
    echo "Notes about the gateway on this host:"
    echo "  - Stalwart receives the mail of port 25 from the gateway (address $STW_GATEWAYS);"
    echo "    the original IP of each connection is in $GW_LOG_DIR/mainlog and in the Received header."
    echo "  - SPF, reverse DNS and DMARC verification and the spam filter of Stalwart are off:"
    echo "    SPFBL does these checks before. This is a condition of the Irondome: do not"
    echo "    turn them on again while the gateway is in use."
    echo "  - Ports 465, 587 and 993 stay with Stalwart: nothing changes for the mail clients."
    echo "  - Changed line of $STW_PORT_FILE:"
    echo "   $(grep -F "$STW_MARK" "$STW_PORT_FILE" 2>/dev/null | head -1)"
    echo "    If a deploy writes \"25:25\" back, the gateway guard changes it again."
    echo "  - To give port 25 back to Stalwart at any time: $0 rollback"
}

function gw_installed() {
    [ -x "$GW_EXIM" ] && [ -f "$GW_DIR/etc/exim.conf" ]
}

function gw_state_file() {
    # The gateway keeps its state in GW_DIR; version 2.1 kept it in /var/lib/spfbl.
    EXIM_STATE="$GW_DIR/irondome.state"
    if [ -f "$GW_OLD_STATE" ] && [ ! -f "$EXIM_STATE" ] && [ -d "$GW_DIR" ]; then
        mv -f "$GW_OLD_STATE" "$EXIM_STATE"
        rmdir /var/lib/spfbl 2>/dev/null
    fi
}

function gw_check() {
    # Everything that can stop the installation is checked here,
    # before any change in the host.
    if [ "$GW_BACKEND" = "stalwart" ]; then
        stw_check
        return
    fi
    case "$DISTRO_FAMILY" in
        debian|ubuntu|rhel) ;;
        *) fail "The SPFBL gateway is only supported on Debian, Ubuntu and the RHEL family." ;;
    esac
    command -v postconf >/dev/null || fail "$PANEL_NAME was found, but its Postfix mail server is not installed."
    command -v systemctl >/dev/null || fail "The SPFBL gateway needs systemd."
    command -v ss >/dev/null || pkg_install iproute2 2>/dev/null || pkg_install iproute
    POSTFIX_MASTER="$(postconf -h config_directory)/master.cf"
    [ -f "$POSTFIX_MASTER" ] || fail "The Postfix file $POSTFIX_MASTER was not found."
    [ -n "$GW_EXIM_SHA256" ] || fail "The checksum of the Exim source is not defined in this script."
    gw_state_file
    if ! gw_installed; then
        [[ $(port_owner 25) == *master* ]] || fail "Postfix is not listening on port 25. Installation aborted."
        local port
        for port in "$GW_INBOUND_PORT" "$GW_LOCAL_PORT"; do
            [ -z "$(port_owner "$port")" ] || fail "The port $port is already in use. Installation aborted."
        done
        [ -n "$(gw_master_public)" ] || fail "The port 25 service was not found in $POSTFIX_MASTER."
    fi
    # Only while Postfix still has port 25: after the switch nobody can
    # authenticate there anymore.
    if [ -n "$(gw_master_public)" ]; then
        gw_check_webmail
        gw_check_sasl
    fi
    gw_check_tls
    gw_check_monit
    return 0
}

function gw_tls_files() {
    # Certificate and key of Postfix, the same ones the gateway copies.
    if [ "$GW_BACKEND" = "stalwart" ]; then
        # Stalwart: the PEM files in the host directory mounted on
        # /etc/stalwart, or STALWART_TLS_CERT and STALWART_TLS_KEY. A
        # certificate kept only in the Stalwart database (ACME) is not
        # reachable: without files, the gateway does not offer STARTTLS.
        local src pair
        GW_TLS_SRC_CERT="$STALWART_TLS_CERT"
        GW_TLS_SRC_KEY="$STALWART_TLS_KEY"
        if [ -z "$GW_TLS_SRC_CERT" ]; then
            src=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/etc/stalwart"}}{{.Source}}{{end}}{{end}}' "$STW_CONTAINER" 2>/dev/null)
            for pair in "tls/fullchain.pem tls/privkey.pem" "tls/cert.pem tls/key.pem" "fullchain.pem privkey.pem"; do
                if [ -n "$src" ] && [ -f "$src/${pair% *}" ] && [ -f "$src/${pair#* }" ]; then
                    GW_TLS_SRC_CERT="$src/${pair% *}"
                    GW_TLS_SRC_KEY="$src/${pair#* }"
                    break
                fi
            done
        fi
        return
    fi
    GW_TLS_SRC_CERT=$(postconf -h smtpd_tls_cert_file 2>/dev/null)
    GW_TLS_SRC_KEY=$(postconf -h smtpd_tls_key_file 2>/dev/null)
    local chain
    chain=$(postconf -h smtpd_tls_chain_files 2>/dev/null | awk '{print $1}')
    if [ -z "$GW_TLS_SRC_CERT" ] || [ "$GW_TLS_SRC_CERT" = "none" ] || [ ! -f "$GW_TLS_SRC_CERT" ]; then
        GW_TLS_SRC_CERT="$chain"
        GW_TLS_SRC_KEY="$chain"
    fi
    if [ -z "$GW_TLS_SRC_KEY" ] || [ "$GW_TLS_SRC_KEY" = "none" ]; then
        GW_TLS_SRC_KEY="$GW_TLS_SRC_CERT"
    fi
}

function gw_check_tls() {
    # Warnings only: without a valid certificate Exim still receives mail,
    # but STARTTLS fails or is not offered.
    gw_tls_files
    if [ -z "$GW_TLS_SRC_CERT" ] || [ ! -r "$GW_TLS_SRC_CERT" ] || [ ! -r "$GW_TLS_SRC_KEY" ]; then
        echo "WARNING: the $(gw_backend_name) certificate was not found. The gateway will not offer STARTTLS."
    elif command -v openssl >/dev/null; then
        if ! openssl x509 -in "$GW_TLS_SRC_CERT" -noout -checkend 0 >/dev/null 2>&1; then
            echo "WARNING: the $(gw_backend_name) certificate $GW_TLS_SRC_CERT has expired."
        elif ! openssl x509 -in "$GW_TLS_SRC_CERT" -noout -checkend 604800 >/dev/null 2>&1; then
            echo "WARNING: the $(gw_backend_name) certificate $GW_TLS_SRC_CERT expires in less than 7 days."
        fi
    fi
}

function gw_check_monit() {
    # Warning only: a monit rule for Postfix on port 25 would fight the gateway.
    systemctl is-active --quiet monit 2>/dev/null || return 0
    if grep -rqsiE 'postfix|port[[:space:]]+25([^0-9]|$)' /etc/monit.d /etc/monit/conf.d /etc/monit/conf-enabled /etc/monitrc /etc/monit/monitrc 2>/dev/null; then
        echo "WARNING: monit watches Postfix or port 25. After the switch, port 25 belongs to"
        echo "the Exim gateway: adjust the monit rule, or monit may restart Postfix in a loop."
    fi
}

function gw_webmail_files() {
    # Roundcube configurations of the panels with the gateway.
    local file
    for file in /usr/local/cwpsrv/var/services/roundcube/config/config.inc.php \
                /opt/www/roundcubemail/config/config.inc.php \
                /var/www/roundcubemail/config/config.inc.php \
                /usr/share/roundcubemail/config/config.inc.php \
                /etc/roundcubemail/config.inc.php; do
        [ -f "$file" ] && echo "$file"
    done
}

function gw_roundcube_value() {
    # Last value of $config['<name>'] in a Roundcube configuration.
    sed -n "s/^[[:space:]]*\\\$config\['$2'\][[:space:]]*=[[:space:]]*\(.*\);.*/\1/p" "$1" | tail -1 | tr -d "'\" "
}

function gw_check_webmail() {
    # A webmail of this host authenticating on port 25 never stops by
    # itself: it must move to the submission port before the switch.
    local file host port user myhost bad=""
    myhost=$(postconf -h myhostname 2>/dev/null)
    for file in $(gw_webmail_files); do
        host=$(gw_roundcube_value "$file" smtp_host)
        [ -n "$host" ] || host=$(gw_roundcube_value "$file" smtp_server)
        port=$(gw_roundcube_value "$file" smtp_port)
        user=$(gw_roundcube_value "$file" smtp_user)
        [ -n "$user" ] || continue
        case "$host" in
            ssl://*|tls://*) [[ $host == ssl://* ]] && [ -z "$port" ] && port=465; host=${host#*://} ;;
        esac
        if [[ $host =~ :([0-9]+)$ ]]; then
            port=${BASH_REMATCH[1]}
            host=${host%:*}
        fi
        host=${host#[}; host=${host%]}
        case "$host" in
            ""|localhost|127.0.0.1|::1|"$myhost") ;;
            *) continue ;;
        esac
        [ "${port:-25}" = "25" ] && bad="$bad $file"
    done
    [ -z "$bad" ] && return 0
    echo ""
    echo "The webmail of this host authenticates on port 25:"
    for file in $bad; do
        echo "    $file"
    done
    echo "The SPFBL gateway does not offer authentication on port 25, so the webmail"
    echo "would stop sending after the switch. Move it to the submission port, with"
    echo "these lines in the file above (the certificate must be valid for this name):"
    echo "    \$config['smtp_host'] = 'tls://$myhost:587';"
    echo "    \$config['smtp_port'] = 587;"
    echo "Older Roundcube versions use smtp_server instead of smtp_host."
    echo "Then send a test message through the webmail and run this installation again."
    exit 1
}

###########################################################################
# Authenticated relay on port 25
#
# Exim does not offer AUTH on port 25. Whoever sends authenticated mail
# through port 25 of Postfix must move to 587 or 465 before the switch.
###########################################################################

function gw_mail_log() {
    # Lines of postfix/smtpd since the date $1 (any "date -d" format).
    local since epoch lines file
    since=$(date -d "$1" '+%Y-%m-%d %H:%M:%S') || return 0
    epoch=$(date -d "$1" +%s)
    if command -v journalctl >/dev/null; then
        lines=$(journalctl -q -o short-iso --since "$since" -t postfix/smtpd 2>/dev/null)
        if [ -n "$lines" ]; then
            echo "$lines"
            return 0
        fi
    fi
    # Mail log file: classic ("Nov 21 13:00:01") or ISO timestamps.
    for file in /var/log/maillog /var/log/mail.log; do
        [ -f "$file" ] || continue
        tail -n 500000 "$file" | grep -E 'postfix/smtpd\[[0-9]+\]:' | awk -v since="$epoch" -v year="$(date +%Y)" -v now="$(date +%s)" '
            BEGIN {
                split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", m, " ")
                for (i = 1; i <= 12; i++) mon[m[i]] = i
            }
            {
                if ($1 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T/) {
                    t = mktime(substr($1, 1, 4) " " substr($1, 6, 2) " " substr($1, 9, 2) " " \
                        substr($1, 12, 2) " " substr($1, 15, 2) " " substr($1, 18, 2))
                } else if ($1 in mon) {
                    split($3, h, ":")
                    t = mktime(year " " mon[$1] " " $2 " " h[1] " " h[2] " " h[3])
                    if (t > now + 86400) t = mktime((year - 1) " " mon[$1] " " $2 " " h[1] " " h[2] " " h[3])
                } else {
                    next
                }
                if (t >= since) print
            }'
        return 0
    done
}

function gw_sasl_report() {
    # Successful logins (lines with client= and sasl_username=), by user and client.
    grep -E 'postfix/smtpd\[[0-9]+\]: .*client=.*sasl_username=' | awk '
        {
            ts = ($1 ~ /^[0-9][0-9][0-9][0-9]-/) ? $1 : $1 " " $2 " " $3
            match($0, /client=[^,]+/); c = substr($0, RSTART + 7, RLENGTH - 7)
            match($0, /sasl_username=[^, ]+/); u = substr($0, RSTART + 14, RLENGTH - 14)
            k = u "  " c; n[k]++; last[k] = ts
        }
        END { for (k in n) printf "    %6d  %s  (last: %s)\n", n[k], k, last[k] }' | sort -k2
}

function gw_sasl_separable() {
    # True when every other public smtpd service of master.cf has its own
    # syslog_name: then "postfix/smtpd" in the log is port 25 only.
    awk '
        function flush(   port, host) {
            if (type == "inet" && cmd == "smtpd" && !inblock) {
                port = name; host = ""
                if (match(name, /:[^:]*$/)) { host = substr(name, 1, RSTART - 1); port = substr(name, RSTART + 1) }
                loopback = (host == "127.0.0.1" || host == "[::1]" || host == "localhost")
                if (port != "smtp" && port != "25" && !loopback && body !~ /syslog_name=/) bad = 1
            }
            type = ""
        }
        /^# BEGIN SPFBL$/ { flush(); inblock = 1; next }
        /^# END SPFBL$/ { flush(); inblock = 0; next }
        /^[^#[:space:]]/ { flush(); name = $1; type = $2; cmd = $8; body = $0; next }
        /^[[:space:]]+[^[:space:]#]/ { body = body " " $0 }
        END { flush(); exit bad }' "$POSTFIX_MASTER"
}

function gw_sasl_tag() {
    # Gives a syslog_name to every other public smtpd service of master.cf
    # (submission, smtps...), so that "postfix/smtpd" in the log is port
    # 25 only. Only log names change; the services stay the same.
    local tmp="$POSTFIX_MASTER.spfbl-tmp"
    cp -a "$POSTFIX_MASTER" "$POSTFIX_MASTER.spfbl-$(date +%Y%m%d%H%M%S)" || return 1
    awk '
        function label(name,   port) {
            port = name
            if (match(name, /:[^:]*$/)) port = substr(name, RSTART + 1)
            if (port == "submission" || port == "587") return "postfix/submission"
            if (port == "smtps" || port == "submissions" || port == "465") return "postfix/smtps"
            gsub(/[^A-Za-z0-9_.-]/, "_", port)
            return "postfix/smtpd-" port
        }
        function flush(   port, host, loopback) {
            if (n == 0) return
            if (type == "inet" && cmd == "smtpd" && !inblock) {
                port = name; host = ""
                if (match(name, /:[^:]*$/)) { host = substr(name, 1, RSTART - 1); port = substr(name, RSTART + 1) }
                loopback = (host == "127.0.0.1" || host == "[::1]" || host == "localhost")
                if (port != "smtp" && port != "25" && !loopback && body !~ /syslog_name=/) {
                    print entry[1]
                    print "  -o syslog_name=" label(name)
                    for (i = 2; i <= n; i++) print entry[i]
                    n = 0; return
                }
            }
            for (i = 1; i <= n; i++) print entry[i]
            n = 0
        }
        /^# BEGIN SPFBL$/ { flush(); inblock = 1; print; next }
        /^# END SPFBL$/ { flush(); inblock = 0; print; next }
        /^[^#[:space:]]/ { flush(); name = $1; type = $2; cmd = $8; body = $0; n = 1; entry[1] = $0; next }
        /^[[:space:]]+[^[:space:]#]/ && n { body = body " " $0; entry[++n] = $0; next }
        { flush(); print }
        END { flush() }' "$POSTFIX_MASTER" > "$tmp" || { rm -f "$tmp"; return 1; }
    cat "$tmp" > "$POSTFIX_MASTER" && rm -f "$tmp"
    gw_postfix_reload
}

function gw_check_sasl() {
    # Exim does not offer AUTH on port 25: the installation goes on only
    # after 24 hours without authenticated logins on port 25 of Postfix.
    local value report tagged since ready
    value=$(postconf -h smtpd_sasl_auth_enable 2>/dev/null)
    [ "$value" = "yes" ] || return 0
    if [ "$SPFBL_SASL_PORT25" = "none" ]; then
        echo "Authentication on port 25: check skipped (SPFBL_SASL_PORT25=none)."
        echo "The administrator confirmed that nobody authenticates on port 25."
        return 0
    fi
    if ! gw_sasl_separable; then
        # The log does not separate port 25 from the other SMTP ports yet:
        # the other services get their own syslog_name and the check
        # starts counting from now.
        gw_sasl_tag || fail "Could not give a syslog_name to the SMTP services of $POSTFIX_MASTER."
        gw_sasl_separable || fail "The SMTP services of $POSTFIX_MASTER still have no syslog_name."
        state_set_once SASL_TAGGED "$(date +%s)"
        echo ""
        echo "Postfix offers authentication (SASL) on port 25, and its log did not separate"
        echo "port 25 from the submission ports. The services submission and smtps of"
        echo "$POSTFIX_MASTER now have their own syslog_name (a backup was kept)."
    fi
    tagged=$(state_get SASL_TAGGED)
    since="24 hours ago"
    if [ -n "$tagged" ] && [ "$tagged" -gt "$(date -d "24 hours ago" +%s)" ]; then
        since="@$tagged"
    fi
    report=$(gw_mail_log "$since" | gw_sasl_report)
    if [ -n "$report" ]; then
        echo ""
        echo "Authenticated logins (SASL) on port 25 since $(date -d "$since" '+%Y-%m-%d %H:%M'):"
        echo "$report"
        echo ""
        echo "The SPFBL gateway does not offer authentication on port 25."
        echo "After the switch, these senders would have their mail refused."
        echo "Move them to the submission ports: 587 (STARTTLS) or 465 (TLS)."
        echo "Then run this installation again, 24 hours after the last login above."
        exit 1
    fi
    if [ -n "$tagged" ] && [ "$tagged" -gt "$(date -d "24 hours ago" +%s)" ]; then
        ready=$(date -d "@$((tagged + 86400))" '+%Y-%m-%d %H:%M')
        echo ""
        echo "No authenticated login on port 25 so far, but port 25 is logged apart only"
        echo "since $(date -d "@$tagged" '+%Y-%m-%d %H:%M'). The check needs 24 hours of log."
        echo "Nothing else was changed. Run this installation again after $ready."
        exit 1
    fi
    return 0
}

###########################################################################
# Postfix master.cf
###########################################################################

function gw_quota_policy() {
    # Dovecot quota policy (iRedMail: inet:127.0.0.1:12340). It refuses
    # full mailboxes at RCPT time; it is not a spam filter, so it stays on
    # the inbound port. Printed with commas, ready for a master.cf -o.
    postconf -h smtpd_recipient_restrictions 2>/dev/null | tr ',' ' ' |
        grep -oE 'check_policy_service[[:space:]]+[^[:space:]]+:12340' | head -1 | tr -s ' ' ','
}

function gw_master_awk() {
    # Shared parser of master.cf: an entry starts on a line without
    # leading space; the following indented lines belong to it.
    # Mode "public": prints the port 25 entries outside the SPFBL block.
    # Mode "block": prints the SPFBL services.
    # Mode "close": comments out those port 25 entries.
    [ -f "$POSTFIX_MASTER" ] || return 1
    local quota=""
    [ "$1" = "block" ] && quota=$(gw_quota_policy)
    awk -v mode="$1" -v inport="$GW_INBOUND_PORT" -v localport="$GW_LOCAL_PORT" -v quota="$quota" '
        function public_smtp(name, type,   i, host, port) {
            if (type != "inet") return 0
            i = match(name, /:[^:]*$/)
            if (i) { host = substr(name, 1, i - 1); port = substr(name, i + 1) }
            else { host = ""; port = name }
            # Loopback included: Exim listens on every address of port 25.
            return (port == "smtp" || port == "25")
        }
        /^# BEGIN SPFBL$/ { inblock = 1 }
        /^[^#[:space:]]/ {
            n++; name[n] = $1; type[n] = $2; chroot[n] = $5; command[n] = $8; extra[n] = ""
            pub[n] = !inblock && public_smtp($1, $2)
            closing = (mode == "close" && pub[n])
            if (closing) { print "#SPFBL# " $0; next }
            if (mode == "public" && pub[n]) print
        }
        /^[[:space:]]+[^[:space:]#]/ && n {
            extra[n] = extra[n] $0 "\n"
            if (closing) { print "#SPFBL# " $0; next }
        }
        /^# END SPFBL$/ { inblock = 0 }
        mode == "close" { print }
        END {
            if (mode != "block") exit
            # Original settings: the smtpd of port 25, or the smtpd behind postscreen.
            src = 0
            for (i = 1; i <= n; i++) if (pub[i] && command[i] == "smtpd") { src = i; break }
            if (!src) for (i = 1; i <= n; i++) if (name[i] == "smtpd" && type[i] == "pass") { src = i; break }
            ch = src ? chroot[src] : "n"
            print "# BEGIN SPFBL"
            print "# Inbound mail checked by the SPFBL Irondome gateway (Exim on port 25)."
            print "# Spam, SPF, DNSBL and antivirus checks were already done by the gateway:"
            print "# no content filter, header/body checks or milters here."
            print "127.0.0.1:" inport "      inet  n       -       " ch "       -       -       smtpd"
            print "  -o syslog_name=postfix/spfbl-inbound"
            print "  -o content_filter="
            print "  -o receive_override_options=no_header_body_checks,no_milters"
            print "  -o smtpd_client_restrictions="
            print "  -o smtpd_helo_restrictions="
            print "  -o smtpd_sender_restrictions="
            print "  -o smtpd_relay_restrictions=reject_unauth_destination"
            if (quota != "") print "  -o smtpd_recipient_restrictions=reject_unauth_destination," quota
            else print "  -o smtpd_recipient_restrictions=reject_unauth_destination"
            print "  -o smtpd_data_restrictions="
            print "  -o smtpd_end_of_data_restrictions="
            print "  -o smtpd_reject_unlisted_recipient=yes"
            print "  -o smtpd_sasl_auth_enable=no"
            print "  -o smtpd_tls_security_level=none"
            print "  -o smtpd_milters="
            print "# Mail from this host, with the original settings of port 25."
            print "127.0.0.1:" localport "      inet  n       -       " ch "       -       -       smtpd"
            if (src) printf "%s", extra[src]
            print "  -o syslog_name=postfix/spfbl-local"
            print "# END SPFBL"
        }' "$POSTFIX_MASTER"
}

function gw_master_public() {
    gw_master_awk public
}

function gw_postfix_reload() {
    # Starts Postfix if a previous master.cf left it stopped.
    postfix check || return 1
    if postfix status >/dev/null 2>&1; then
        postfix reload
    else
        postfix start
    fi
}

function gw_master_clean() {
    # master.cf without anything of SPFBL: the block of the internal
    # ports (and the blank line before it) goes away and the port 25
    # entries closed by the switch are open again. Changes made by the
    # panel after the installation are kept.
    awk '
        /^# BEGIN SPFBL$/ { skip = 1; pending = ""; next }
        skip { if (/^# END SPFBL$/) skip = 0; next }
        /^$/ { pending = pending "\n"; next }
        { printf "%s", pending; pending = ""; sub(/^#SPFBL# /, ""); print }
        END { printf "%s", pending }' "$POSTFIX_MASTER"
}

function gw_postfix_restore() {
    # master.cf as it was before the gateway, with port 25 back to Postfix.
    local clean
    clean=$(gw_master_clean) || return 1
    printf "%s\n" "$clean" > "$POSTFIX_MASTER"
    gw_postfix_reload
}

function gw_stop_exim() {
    # Stops the gateway Exim and makes sure that port 25 is free before
    # Postfix gets it back. "systemctl disable --now" is not enough: the
    # unit is a link into GW_DIR, and once it vanishes systemd may not stop
    # the daemon, which keeps port 25 and Postfix cannot bind it.
    local try pids
    systemctl stop spfbl-exim.service >/dev/null 2>&1
    for try in $(seq 1 10); do
        pids=$(pgrep -f "^$GW_DIR/bin/exim" 2>/dev/null)
        [ -z "$pids" ] && [[ $(port_owner 25) != *exim* ]] && break
        sleep 1
    done
    pids=$(pgrep -f "^$GW_DIR/bin/exim" 2>/dev/null)
    if [ -n "$pids" ]; then
        echo "The gateway Exim did not stop with systemd: ending its processes ($(echo $pids))."
        kill $pids 2>/dev/null
        sleep 2
        pids=$(pgrep -f "^$GW_DIR/bin/exim" 2>/dev/null)
        [ -n "$pids" ] && kill -9 $pids 2>/dev/null && sleep 1
    fi
    systemctl disable spfbl-exim.service >/dev/null 2>&1
    if [[ $(port_owner 25) == *exim* ]]; then
        echo "WARNING: an Exim process still holds port 25: $(ss -ltnp '( sport = :25 )' 2>/dev/null | tail -n +2 | head -2)"
        return 1
    fi
    return 0
}

function gw_abort() {
    # Something failed: Postfix gets port 25 back, as before the gateway.
    if [ "$GW_BACKEND" = "stalwart" ]; then
        stw_abort "$1"
    fi
    gw_stop_exim
    gw_postfix_restore
    fail "$1 Postfix was put back on port 25, with the master.cf it had before the gateway."
}

function gw_postfix_add_ports() {
    # Opens the internal ports. On the installation, Postfix keeps port 25
    # until the switch. With "close", the Exim gateway is already running
    # and port 25 is closed in the same reload, to avoid a bind conflict.
    if ! grep -q '^# BEGIN SPFBL$' "$POSTFIX_MASTER"; then
        # First installation, or the panel rewrote master.cf: this is the original.
        cp -p "$POSTFIX_MASTER" "$POSTFIX_MASTER.bak-spfbl"
        local block
        block=$(gw_master_awk block)
        printf "\n%s\n" "$block" >> "$POSTFIX_MASTER"
    fi
    if [ "$1" = "close" ] && [ -n "$(gw_master_public)" ]; then
        local closed
        closed=$(gw_master_awk close) && printf "%s\n" "$closed" > "$POSTFIX_MASTER"
    fi
    if command -v selinuxenabled >/dev/null && selinuxenabled; then
        command -v semanage >/dev/null || pkg_install policycoreutils-python-utils
        local port
        for port in "$GW_INBOUND_PORT" "$GW_LOCAL_PORT"; do
            semanage port -a -t smtp_port_t -p tcp "$port" 2>/dev/null ||
            semanage port -m -t smtp_port_t -p tcp "$port" 2>/dev/null
        done
    fi
    gw_postfix_reload || gw_abort "Postfix did not accept the internal ports."
    port_listening "$GW_INBOUND_PORT" && port_listening "$GW_LOCAL_PORT" ||
        gw_abort "Postfix is not answering on the ports $GW_INBOUND_PORT and $GW_LOCAL_PORT."
}

###########################################################################
# Exim
###########################################################################

function gw_install_build_deps() {
    if [ "$DISTRO_FAMILY" = "rhel" ]; then
        # pcre2-devel and gdbm-devel come from CRB (EL9 and EL10) or PowerTools (EL8).
        pkg_install dnf-plugins-core
        dnf config-manager --set-enabled crb 2>/dev/null || dnf config-manager --set-enabled powertools 2>/dev/null
        pkg_install gcc make pkgconf-pkg-config pcre2-devel openssl-devel gdbm-devel perl xz tar
    else
        pkg_install build-essential pkg-config libpcre2-dev libssl-dev libgdbm-dev perl xz-utils
    fi
}

function gw_user() {
    # System user of the gateway Exim. Created before "config", so that
    # spfbl.conf gets its group at once.
    if ! getent passwd "$GW_USER" >/dev/null; then
        useradd --system --user-group --no-create-home --home-dir "$GW_DIR/spool" --shell "$(command -v nologin || echo /sbin/nologin)" "$GW_USER"
    fi
}

function gw_dirs() {
    # Directories of GW_DIR. The Exim user writes in spool, log and var.
    gw_user
    mkdir -p "$GW_DIR/bin" "$GW_DIR/etc" "$GW_DIR/spool" "$GW_LOG_DIR" "$GW_VAR_DIR" "$GW_BACKUP_DIR" "$GW_UNIT_DIR"
    # The whole spool: a directory created by root inside it (a scan test,
    # for example) would stop Exim from unpacking messages for clamd.
    chown -R "$GW_USER:$GW_USER" "$GW_DIR/spool"
    chown "$GW_USER:$GW_USER" "$GW_LOG_DIR" "$GW_VAR_DIR"
    chmod 750 "$GW_DIR/spool" "$GW_LOG_DIR" "$GW_VAR_DIR"
    chmod 700 "$GW_BACKUP_DIR"
}

function gw_build() {
    # Compiles Exim into $GW_DIR, apart from the packages of the system.
    gw_dirs
    # Version 2.2 compiled Exim without IPv6: it is compiled again.
    if gw_installed && "$GW_EXIM" -bV 2>/dev/null | head -1 | grep -q "Exim version $GW_EXIM_VERSION " &&
            "$GW_EXIM" -bV 2>/dev/null | grep -qE '^Support for:.* IPv6( |$)'; then
        echo "Exim $GW_EXIM_VERSION is already compiled."
        return 0
    fi
    gw_install_build_deps
    local work source
    work=$(mktemp -d) || fail "Could not create a temporary directory."
    # The current release first; if it already moved to old/, from there.
    if ! curl -fsSL --connect-timeout 10 -m 300 "$GW_EXIM_URL" -o "$work/exim.tar.xz" ||
            [ ! -s "$work/exim.tar.xz" ]; then
        echo "Exim $GW_EXIM_VERSION is no longer in the main directory: trying old/."
        download "$GW_EXIM_URL_OLD" "$work/exim.tar.xz"
    fi
    if ! echo "$GW_EXIM_SHA256  $work/exim.tar.xz" | sha256sum -c --quiet; then
        rm -rf "$work"
        fail "The Exim source does not match the expected checksum."
    fi
    tar -xJf "$work/exim.tar.xz" -C "$work" || fail "The Exim source could not be extracted."
    source="$work/exim-$GW_EXIM_VERSION"
    mkdir -p "$source/Local"
    cat > "$source/Local/Makefile" <<EOF
# SPFBL Irondome gateway build of Exim.
BIN_DIRECTORY=$GW_DIR/bin
CONFIGURE_FILE=$GW_DIR/etc/exim.conf
EXIM_USER=ref:$GW_USER
SPOOL_DIRECTORY=$GW_DIR/spool
LOG_FILE_PATH=$GW_LOG_DIR/%slog
PID_FILE_PATH=/run/spfbl-exim/exim.pid
ROUTER_ACCEPT=yes
ROUTER_DNSLOOKUP=yes
ROUTER_MANUALROUTE=yes
ROUTER_REDIRECT=yes
TRANSPORT_SMTP=yes
TRANSPORT_APPENDFILE=yes
TRANSPORT_PIPE=yes
LOOKUP_DBM=yes
LOOKUP_LSEARCH=yes
# Without it, Exim only listens on IPv4 and the IPv6 of port 25 is lost.
HAVE_IPV6=YES
PCRE2_CONFIG=yes
USE_OPENSSL=yes
USE_OPENSSL_PC=openssl
TLS_LIBS=-lssl -lcrypto
WITH_CONTENT_SCAN=yes
USE_GDBM=yes
DBMLIB=-lgdbm
FIXED_NEVER_USERS=root
HEADERS_CHARSET="ISO-8859-1"
SYSTEM_ALIASES_FILE=/etc/aliases
CHOWN_COMMAND=/bin/chown
CHGRP_COMMAND=/bin/chgrp
CHMOD_COMMAND=/bin/chmod
TMPDIR="/tmp"
COMPRESS_COMMAND=/usr/bin/gzip
COMPRESS_SUFFIX=gz
ZCAT_COMMAND=/usr/bin/zcat
EOF
    echo "Compiling Exim $GW_EXIM_VERSION. This may take a few minutes..."
    if ! (cd "$source" && make -j"$(nproc)" && make install) > "$GW_LOG_DIR/build.log" 2>&1; then
        rm -rf "$work"
        fail "Exim compilation failed. See $GW_LOG_DIR/build.log."
    fi
    rm -rf "$work"
    "$GW_EXIM" -bV 2>/dev/null | grep -q 'Content_Scanning' || fail "The compiled Exim has no content scanning support."
    "$GW_EXIM" -bV 2>/dev/null | grep -qE '^Support for:.* IPv6( |$)' || fail "The compiled Exim has no IPv6 support."
}

function gw_links() {
    # "spfbl holding" calls exim and exiqgrep, and its PATH does not reach
    # GW_DIR. Another Exim of the system is never replaced.
    local tool current
    for tool in exim exiqgrep; do
        current=$(PATH=/sbin:/usr/sbin:/bin:/usr/bin command -v "$tool" 2>/dev/null)
        if [ -n "$current" ]; then
            echo "WARNING: $current already exists; \"spfbl holding\" will use it instead of the gateway $tool."
        else
            ln -sfn "$GW_DIR/bin/$tool" "/usr/local/sbin/$tool"
        fi
    done
}

function gw_clamav_databases() {
    # Downloads the official databases when the directory of the clamd
    # configuration $1 has none, and keeps freshclam updating them.
    local dbs
    dbs=$(awk '$1 == "DatabaseDirectory" {print $2}' "$1" 2>/dev/null | tail -1)
    dbs="${dbs:-/var/lib/clamav}"
    if ! clamav_dbs_ready "$dbs"; then
        echo "ClamAV databases missing in $dbs: running freshclam."
        clamav_fetch_dbs "$dbs"
    fi
    systemctl enable --now clamav-freshclam.service 2>/dev/null
}

function gw_install_clamav() {
    if [ "$DISTRO_FAMILY" = "rhel" ]; then
        # A clamd instance already installed is always reused, like the
        # clamd@amavisd of iRedMail, and started again if it was stopped.
        local conf name unit
        for conf in /etc/clamd.d/*.conf; do
            [ -f "$conf" ] || continue
            name=$(basename "$conf" .conf)
            [ "$name" = "scan" ] && continue
            grep -q '^LocalSocket[[:space:]]' "$conf" || continue
            unit=$(clamd_service_for "$conf") || continue
            state_set_once CLAMAV_PACKAGES "present"
            echo "Reusing the $unit service of this host ($conf)."
            command -v setsebool >/dev/null && setsebool -P antivirus_can_scan_system 1 2>/dev/null
            # The instance may never have run (CWP without Amavis): clamd
            # does not start without databases, and freshclam may be off.
            gw_clamav_databases "$conf"
            systemctl is-active --quiet "$unit" || systemctl enable --now "$unit"
            return 0
        done
        if rpm -q clamd >/dev/null 2>&1; then
            state_set_once CLAMAV_PACKAGES "present"
        else
            state_set_once CLAMAV_PACKAGES "installed"
            rpm -q epel-release >/dev/null 2>&1 || pkg_install epel-release
            pkg_install clamav clamd clamav-update
        fi
        rhel_scan_socket
        command -v setsebool >/dev/null && setsebool -P antivirus_can_scan_system 1
        clamav_dbs_ready || clamav_fetch_dbs
        systemctl enable --now clamav-freshclam.service 2>/dev/null
        systemctl enable clamd@scan 2>/dev/null
        systemctl restart clamd@scan
    else
        if dpkg -s clamav-daemon 2>/dev/null | grep -q '^Status: install ok installed'; then
            state_set_once CLAMAV_PACKAGES "present"
        else
            state_set_once CLAMAV_PACKAGES "installed"
            pkg_install clamav clamav-daemon clamav-freshclam
        fi
        clamav_dbs_ready || clamav_fetch_dbs
        systemctl enable --now clamav-freshclam.service 2>/dev/null
        systemctl enable clamav-daemon.service 2>/dev/null
        systemctl restart clamav-daemon.service
    fi
}

function gw_clamd_access() {
    # clamd reads the files that Exim unpacks in its spool, and Exim must
    # open the clamd socket (iRedMail: /var/run/clamd.amavisd, 0770).
    find_clamd
    if [ -n "$CLAMD_USER" ] && id "$CLAMD_USER" >/dev/null 2>&1 &&
            ! id -nG "$CLAMD_USER" | tr ' ' '\n' | grep -qx "$GW_USER"; then
        usermod -aG "$GW_USER" "$CLAMD_USER"
        # A running process only gets a new group when it starts again:
        # until then clamd cannot read the spool and the scan is skipped.
        local unit
        unit=$(clamd_unit)
        # 2.20: restarted even when it is not active. On a fresh install
        # clamd may be stopped at this point (seen on Ubuntu 24.04: the
        # signature updater had just forced a restart), and leaving it
        # so ended with Exim not scanning anything.
        if [ -n "$unit" ]; then
            echo "Restarting $unit, so that $CLAMD_USER can read the gateway spool."
            systemctl reset-failed "$unit" 2>/dev/null
            systemctl restart "$unit"
            # The socket and its directory are needed just below.
            gw_clamd_wait
        else
            echo "WARNING: restart the clamd of $CLAMD_USER, so that it can read the gateway spool."
        fi
    fi
    local path group
    for path in "$(dirname "${CLAMD_SOCKET:-/nonexistent/x}")" "$CLAMD_SOCKET"; do
        [ -e "$path" ] || continue
        group=$(stat -c %G "$path" 2>/dev/null)
        case "$group" in
            ""|root|UNKNOWN|"$GW_USER") ;;
            *) id -nG "$GW_USER" | tr ' ' '\n' | grep -qx "$group" || usermod -aG "$group" "$GW_USER" ;;
        esac
    done
    gw_clamd_apparmor add
}

function gw_clamd_apparmor() {
    # 2.20: on Ubuntu and Debian, clamd runs under an AppArmor profile that
    # only lets it read known paths; the scan directory of the gateway is
    # not one of them, and clamd answers "Access denied" even with the
    # right group (first seen on Ubuntu 24.04, 16/12/2026). "add" allows the
    # directory in the local part of the profile; "remove" takes it out.
    local profile=/etc/apparmor.d/usr.sbin.clamd extra=/etc/apparmor.d/local/usr.sbin.clamd
    local mark="# SPFBL Irondome gateway"
    [ -f "$profile" ] || return 0
    if [ "$1" = "add" ]; then
        if ! grep -qs 'local/usr.sbin.clamd' "$profile"; then
            echo "WARNING: the AppArmor profile of clamd has no local part: allow $GW_DIR/spool/scan/ in $profile."
            return 0
        fi
        grep -qsF "$GW_DIR/spool/scan/" "$extra" && return 0
        mkdir -p "$(dirname "$extra")"
        printf '%s\n' "$GW_DIR/spool/scan/ r, $mark" "$GW_DIR/spool/scan/** r, $mark" >> "$extra"
        echo "AppArmor: clamd may now read $GW_DIR/spool/scan."
    else
        grep -qsF "$mark" "$extra" || return 0
        grep -vF "$mark" "$extra" > "$extra.spfbl-tmp"
        cat "$extra.spfbl-tmp" > "$extra"
        rm -f "$extra.spfbl-tmp"
    fi
    if command -v apparmor_parser >/dev/null; then
        apparmor_parser -r "$profile" 2>/dev/null ||
            echo "WARNING: the AppArmor profile of clamd could not be reloaded: apparmor_parser -r $profile"
    fi
}

function gw_clamd_wait() {
    # 2.20: waits for the clamd socket before the antivirus test. clamd
    # only creates it after loading the databases, and with the extra
    # signatures that takes more than a minute on a small server. A unit
    # that is stopped is started first. Up to $1 seconds (default 300).
    [ -n "$CLAMD_SOCKET" ] || return 0
    [ -S "$CLAMD_SOCKET" ] && return 0
    local limit="${1:-300}" waited=0 unit
    unit=$(clamd_unit)
    if [ -n "$unit" ] && ! systemctl is-active --quiet "$unit"; then
        # Without main and daily the unit is skipped, not failed.
        if ! clamav_dbs_ready "$CLAMD_DBS"; then
            # Already tried and refused in this run: waiting is useless,
            # and the warning was given.
            [ "$CLAMAV_DBS_FAILED" = "1" ] && return 1
            echo "ClamAV databases missing in ${CLAMD_DBS:-/var/lib/clamav}: running freshclam."
            clamav_fetch_dbs "$CLAMD_DBS" || return 1
        fi
        echo "Starting $unit."
        systemctl reset-failed "$unit" 2>/dev/null
        systemctl start "$unit"
    fi
    echo "Waiting for clamd to load its databases (up to $((limit / 60)) minutes)..."
    while [ ! -S "$CLAMD_SOCKET" ] && [ "$waited" -lt "$limit" ]; do
        sleep 5
        waited=$((waited + 5))
        # A unit that gave up will not create the socket: stop waiting.
        if [ -n "$unit" ] && systemctl is-failed --quiet "$unit"; then
            echo "WARNING: $unit failed to start: journalctl -u $unit -n 30"
            return 1
        fi
    done
    [ -S "$CLAMD_SOCKET" ] && return 0
    echo "WARNING: clamd did not create $CLAMD_SOCKET in $((limit / 60)) minutes."
    return 1
}

function gw_av_pathtest() {
    # 2.20: clamd must read a file of the scan directory by its path, as
    # Exim asks it to (the EICAR test of av_selftest sends a stream and
    # does not see a blocked directory). Only warns.
    command -v clamdscan >/dev/null || return 0
    # Without the official databases the warning was already given.
    gw_clamd_wait || { [ "$CLAMAV_DBS_FAILED" = "1" ] && return 0; }
    local dir="$GW_DIR/spool/scan" file out
    mkdir -p "$dir"
    chown "$GW_USER:$GW_USER" "$dir"
    chmod 750 "$dir"
    file="$dir/spfbl-av-test.$$"
    printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$file"
    chown "$GW_USER:$GW_USER" "$file"
    chmod 640 "$file"
    out=$(clamdscan ${CLAMD_CONF:+--config-file="$CLAMD_CONF"} --no-summary "$file" 2>&1)
    rm -f "$file"
    if echo "$out" | grep -q 'FOUND'; then
        echo "Antivirus test: clamd reads the gateway spool and detected the EICAR test file."
    else
        echo "WARNING: clamd cannot scan the files of $dir: Exim is not scanning messages for viruses."
        echo "$out" | tail -1
    fi
}

function gw_relay_script() {
    # Hosts allowed to send through the gateway: the mynetworks of Postfix,
    # read in real time. Exim runs this script on each check; the list is
    # only rebuilt when main.cf or a file it references changes.
    if [ "$GW_BACKEND" = "stalwart" ]; then
        stw_relay_script
        return
    fi
    cat > "$GW_RELAY_SCRIPT" <<'EOF'
#!/bin/bash
# SPFBL gateway: the Postfix mynetworks as an Exim host list ("<;" separator).
# Written by spfbl.irondome.sh. Exim runs it as its own user.
set -f
CACHE="/opt/spfbl/exim/var/relay_hosts"
STAMP="$CACHE.stamp"
DEFAULT="<; 127.0.0.1 ; ::1"

# Same files, with the same time, size and inode: the cache is valid.
if [ -r "$CACHE" ] && [ -s "$CACHE" ] && [ -r "$STAMP" ] && [ -s "$STAMP" ]; then
    mapfile -t files < <(cut -d' ' -f4- "$STAMP")
    if [ "$(stat -c '%Y %s %i %n' "${files[@]}" 2>/dev/null)" = "$(cat "$STAMP")" ]; then
        cat "$CACHE"
        exit 0
    fi
fi

config=$(postconf -h config_directory 2>/dev/null)
[ -n "$config" ] || { printf '%s' "$DEFAULT"; exit 0; }
files=("$config/main.cf")
entries=(127.0.0.1 ::1)
for token in $(postconf -xh mynetworks 2>/dev/null | tr ',' ' '); do
    negate=""
    if [[ $token == !* ]]; then
        negate="! "
        token=${token#!}
    fi
    case "$token" in
        /*)
            # File with networks, separated by spaces, commas or lines.
            files+=("$token")
            for item in $(sed 's/#.*//' "$token" 2>/dev/null | tr ',' ' '); do
                entries+=("$negate$item")
            done
            ;;
        *:/*)
            # Lookup table (cidr:, hash:, texthash:...): the keys of its source file.
            path=${token#*:}
            files+=("$path")
            for item in $(sed 's/#.*//' "$path" 2>/dev/null | awk 'NF {print $1}'); do
                entries+=("$negate$item")
            done
            ;;
        *)
            entries+=("$negate$token")
            ;;
    esac
done

# Postfix writes IPv6 between brackets: [2001:db8::]/32 and [::1].
list="<;"
for item in "${entries[@]}"; do
    item=${item//\[/}
    item=${item//\]/}
    [ -n "$item" ] && list="$list $item ;"
done
list=${list% ;}

# Only the Exim user writes the cache (root runs it in "exim -bh" tests).
if [ ! -O "${CACHE%/*}" ]; then
    printf '%s' "$list"
    exit 0
fi
umask 022
temp="$CACHE.$$"
if printf '%s' "$list" > "$temp" 2>/dev/null && mv -f "$temp" "$CACHE" 2>/dev/null; then
    if ! { stat -c '%Y %s %i %n' "${files[@]}" > "$STAMP.$$" && mv -f "$STAMP.$$" "$STAMP"; } 2>/dev/null; then
        # A file could not be read: no stamp, the list is rebuilt next time.
        rm -f "$STAMP.$$" "$STAMP"
    fi
else
    rm -f "$temp"
fi
printf '%s' "$list"
EOF
    chmod 755 "$GW_RELAY_SCRIPT"
    rm -f "$GW_VAR_DIR/relay_hosts" "$GW_VAR_DIR/relay_hosts.stamp"
}

function gw_maint_script() {
    # Hourly maintenance of the gateway, by its own systemd timer: copy of
    # the Postfix certificate, readable by the Exim user (Exim is reloaded
    # only when it changes), and the daily rotation of the Exim logs.
    local cert key
    # 2.20: the same files of gw_tls_files, for Postfix and for Stalwart.
    gw_tls_files
    cert="$GW_TLS_SRC_CERT"
    key="$GW_TLS_SRC_KEY"
    if [ -z "$cert" ] || [ ! -f "$cert" ] || [ ! -f "$key" ]; then
        cert=""
        key=""
        rm -rf "$GW_DIR/etc/tls"
        echo "WARNING: the $(gw_backend_name) certificate was not found. Exim will not offer STARTTLS."
    fi
    cat > "$GW_MAINT_SCRIPT" <<EOF
#!/bin/bash
# SPFBL gateway maintenance. Written by spfbl.irondome.sh.
cert="$cert"
key="$key"
if [ -n "\$cert" ]; then
    dir="$GW_DIR/etc/tls"
    mkdir -p "\$dir"
    if ! cmp -s "\$cert" "\$dir/cert.pem" || ! cmp -s "\$key" "\$dir/key.pem"; then
        install -m 640 -o root -g $GW_USER "\$cert" "\$dir/cert.pem"
        install -m 640 -o root -g $GW_USER "\$key" "\$dir/key.pem"
        systemctl reload spfbl-exim.service 2>/dev/null
    fi
fi
# master.cf rewritten by the panel and not seen by the path unit.
[ -x "$GW_GUARD_SCRIPT" ] && "$GW_GUARD_SCRIPT"
# Exim logs: rotated once a day, 14 days kept.
today=\$(date +%Y%m%d)
if [ "\$(cat "$GW_VAR_DIR/logs-rotated" 2>/dev/null)" != "\$today" ]; then
    "$GW_DIR/bin/exicyclog" -k 14 >/dev/null 2>&1
    echo "\$today" > "$GW_VAR_DIR/logs-rotated"
fi
EOF
    chmod 755 "$GW_MAINT_SCRIPT"
    # Today's logs are not rotated by the first run.
    date +%Y%m%d > "$GW_VAR_DIR/logs-rotated"
    "$GW_MAINT_SCRIPT"
}

function gw_guard_script() {
    # Guard of the Postfix master.cf: panels may rewrite it (CWP "Rebuild
    # Mail Server", panel updates). With port 25 open again in master.cf,
    # Postfix cannot bind it (it belongs to Exim) and stops entirely. A
    # systemd path unit runs this script on every change of master.cf; the
    # hourly maintenance runs it too.
    if [ "$GW_BACKEND" = "stalwart" ]; then
        stw_guard_script
        return
    fi
    {
        echo "#!/bin/bash"
        echo "# SPFBL gateway guard of the Postfix master.cf. Written by spfbl.irondome.sh."
        echo "POSTFIX_MASTER=\"$POSTFIX_MASTER\""
        echo "GW_INBOUND_PORT=\"$GW_INBOUND_PORT\""
        echo "GW_LOCAL_PORT=\"$GW_LOCAL_PORT\""
        declare -f gw_quota_policy gw_master_awk gw_master_public
        cat <<'EOF'
# Only while the gateway owns port 25 (switched and not rolled back).
systemctl is-enabled --quiet spfbl-exim.service 2>/dev/null || exit 0
[ -f "$POSTFIX_MASTER" ] || exit 0
exec 9>/run/spfbl-postfix-guard.lock
flock -w 30 9 || exit 0
if grep -q '^# BEGIN SPFBL$' "$POSTFIX_MASTER" && [ -z "$(gw_master_public)" ]; then
    exit 0
fi
logger -t spfbl-gateway "master.cf was rewritten: applying the gateway ports again."
cp -p "$POSTFIX_MASTER" "$POSTFIX_MASTER.rewritten-spfbl"
if ! grep -q '^# BEGIN SPFBL$' "$POSTFIX_MASTER"; then
    # The rewritten file is the new original of the panel.
    cp -p "$POSTFIX_MASTER" "$POSTFIX_MASTER.bak-spfbl"
    block=$(gw_master_awk block) && printf "\n%s\n" "$block" >> "$POSTFIX_MASTER"
fi
if [ -n "$(gw_master_public)" ]; then
    closed=$(gw_master_awk close) && printf "%s\n" "$closed" > "$POSTFIX_MASTER"
fi
if postfix check; then
    if postfix status >/dev/null 2>&1; then
        postfix reload
    else
        postfix start
    fi
    logger -t spfbl-gateway "master.cf fixed; Postfix reloaded."
else
    logger -t spfbl-gateway "master.cf fixed, but postfix check failed: see $POSTFIX_MASTER."
fi
EOF
    } > "$GW_GUARD_SCRIPT"
    chmod 755 "$GW_GUARD_SCRIPT"
}

function gw_csf_ignore() {
    # lfd reports unknown long running processes: the gateway Exim is
    # added to csf.pignore ("add") or taken out of it ("remove").
    local file=/etc/csf/csf.pignore line="exe:$GW_EXIM"
    [ -f "$file" ] || return 0
    if [ "$1" = "add" ]; then
        grep -qxF "$line" "$file" && return 0
        echo "$line" >> "$file"
    else
        grep -qxF "$line" "$file" || return 0
        grep -vxF "$line" "$file" > "$file.spfbl-tmp" && cat "$file.spfbl-tmp" > "$file"
        rm -f "$file.spfbl-tmp"
    fi
    if systemctl is-active --quiet lfd 2>/dev/null; then
        systemctl restart lfd >/dev/null 2>&1
    fi
}

function gw_units() {
    # Units in GW_DIR, linked into systemd.
    local after="postfix.service" watch="$POSTFIX_MASTER" watched="the Postfix master.cf"
    if [ "$GW_BACKEND" = "stalwart" ]; then
        after="docker.service"
        watch="$STW_PORT_FILE"
        watched="the Compose file of Stalwart"
    fi
    cat > "$GW_UNIT_DIR/spfbl-exim.service" <<EOF
[Unit]
Description=SPFBL Irondome gateway (Exim on port 25)
After=network-online.target $after
Wants=network-online.target

[Service]
Type=simple
RuntimeDirectory=spfbl-exim
ExecStart=$GW_EXIM -bdf -q15m
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
    cat > "$GW_UNIT_DIR/spfbl-exim-maint.service" <<EOF
[Unit]
Description=SPFBL Irondome gateway maintenance (certificate and logs)

[Service]
Type=oneshot
ExecStart=$GW_MAINT_SCRIPT
EOF
    cat > "$GW_UNIT_DIR/spfbl-exim-maint.timer" <<EOF
[Unit]
Description=SPFBL Irondome gateway maintenance, every hour

[Timer]
OnCalendar=hourly
Persistent=true

[Install]
WantedBy=timers.target
EOF
    cat > "$GW_UNIT_DIR/spfbl-postfix-guard.service" <<EOF
[Unit]
Description=SPFBL Irondome gateway guard of $watched

[Service]
Type=oneshot
ExecStart=$GW_GUARD_SCRIPT
EOF
    cat > "$GW_UNIT_DIR/spfbl-postfix-guard.path" <<EOF
[Unit]
Description=SPFBL Irondome gateway: watch $watched

[Path]
PathChanged=$watch

[Install]
WantedBy=multi-user.target
EOF
    local unit
    for unit in spfbl-exim.service spfbl-exim-maint.service spfbl-exim-maint.timer spfbl-postfix-guard.service spfbl-postfix-guard.path; do
        # A unit file of version 2.1 in /etc/systemd/system is replaced by the link.
        if [ -f "/etc/systemd/system/$unit" ] && [ ! -L "/etc/systemd/system/$unit" ]; then
            rm -f "/etc/systemd/system/$unit"
        fi
        systemctl link "$GW_UNIT_DIR/$unit" >/dev/null 2>&1 ||
            ln -sf "$GW_UNIT_DIR/$unit" "/etc/systemd/system/$unit"
    done
    systemctl daemon-reload
    systemctl enable --now spfbl-exim-maint.timer >/dev/null 2>&1
    systemctl enable --now spfbl-postfix-guard.path >/dev/null 2>&1
}

function gw_migrate_layout() {
    # Version 2.1: hourly cron for the certificate, logrotate and logs in /var/log.
    rm -f "$GW_OLD_TLS_CRON" "$GW_OLD_LOGROTATE"
    if [ -d "$GW_OLD_LOG_DIR" ]; then
        cp -a "$GW_OLD_LOG_DIR/." "$GW_LOG_DIR/" 2>/dev/null
        rm -rf "$GW_OLD_LOG_DIR"
    fi
}

function gw_configure() {
    gw_dirs
    download "$GITHUB_SPFBL/exim.gateway.conf" "$GW_DIR/etc/exim.conf"
    download "$GITHUB_SPFBL/exim.acl_check_rcpt.conf" "$GW_DIR/etc/acl_check_rcpt.conf"
    download "$GITHUB_SPFBL/exim.acl_check_data.conf" "$GW_DIR/etc/acl_check_data.conf"
    download "$GITHUB_SPFBL/exim.acl_check_dkim.conf" "$GW_DIR/etc/acl_check_dkim.conf"
    gw_migrate_layout
    gw_links
    gw_clamd_access
    clamd_av_target
    gw_relay_script
    gw_guard_script
    gw_maint_script
    gw_csf_ignore add
    local size
    if [ "$GW_BACKEND" = "stalwart" ]; then
        stw_persist
        size="$STW_SIZE_LIMIT"
    else
        size=$(postconf -h message_size_limit 2>/dev/null)
    fi
    {
        echo "# Values of this host, written by spfbl.irondome.sh."
        echo "GW_HOSTNAME = $(gw_hostname)"
        echo "GW_SIZE_LIMIT = ${size:-52428800}"
        echo "GW_AV_SCANNER = clamd:$CLAMD_AV"
        echo "GW_INBOUND_PORT = $GW_INBOUND_PORT"
        echo "GW_LOCAL_PORT = $GW_LOCAL_PORT"
        if [ -f "$GW_DIR/etc/tls/cert.pem" ]; then
            echo "GW_TLS_CERT = $GW_DIR/etc/tls/cert.pem"
            echo "GW_TLS_KEY = $GW_DIR/etc/tls/key.pem"
        fi
    } > "$GW_DIR/etc/local.conf"
    "$GW_EXIM" -bV >/dev/null || fail "The Exim gateway configuration is invalid."
    gw_av_pathtest
    gw_units
}

function gw_smtp_reply() {
    # Last line of an SMTP reply read from the descriptor 3.
    local line
    while IFS= read -r -t 10 line <&3; do
        line=${line%$'\r'}
        [[ $line =~ ^[0-9]{3}- ]] && continue
        echo "$line"
        return 0
    done
    echo "000 no reply"
}

function gw_smtp_rcpt() {
    # SMTP session with Postfix on 127.0.0.1:$1 until RCPT TO:<$2>.
    # Prints the RCPT reply. No message is sent. 2.20: $1 may be host:port.
    local host="127.0.0.1" port="$1"
    if [[ $1 == *:* ]]; then
        host=${1%:*}
        port=${1##*:}
    fi
    (
        exec 3<>"/dev/tcp/$host/$port" || { echo "000 no connection"; exit 0; }
        gw_smtp_reply >/dev/null
        printf 'EHLO spfbl-test.localhost\r\n' >&3
        gw_smtp_reply >/dev/null
        printf 'MAIL FROM:<>\r\n' >&3
        gw_smtp_reply >/dev/null
        printf 'RCPT TO:<%s>\r\n' "$2" >&3
        gw_smtp_reply
        printf 'QUIT\r\n' >&3
    ) 2>/dev/null
}

function gw_test() {
    # The two paths through Postfix and the relay control of Exim.
    # Nothing is delivered and the SPFBL server is not queried.
    if [ "$GW_BACKEND" = "stalwart" ]; then
        stw_test
        return
    fi
    local reply local_rcpt
    # 1. Inbound port: no relay.
    reply=$(gw_smtp_rcpt "$GW_INBOUND_PORT" spfbl-relay-test@example.com)
    [[ $reply == 5* || $reply == 4* ]] ||
        gw_abort "Relay test failed: Postfix accepted mail for example.com on port $GW_INBOUND_PORT ($reply)."
    # 2. Inbound port: a local address is accepted (warning only: the
    #    postmaster of the host name may not exist in some panels).
    local_rcpt="postmaster@$(postconf -h myhostname)"
    reply=$(gw_smtp_rcpt "$GW_INBOUND_PORT" "$local_rcpt")
    [[ $reply == 250* ]] || echo "WARNING: Postfix on port $GW_INBOUND_PORT did not accept $local_rcpt: $reply"
    # 3. Local port: the hosts of mynetworks keep their relay.
    reply=$(gw_smtp_rcpt "$GW_LOCAL_PORT" spfbl-relay-test@example.com)
    [[ $reply == 250* ]] ||
        gw_abort "The hosts of mynetworks could not relay through Postfix on port $GW_LOCAL_PORT ($reply)."
    # 4. Exim asks Postfix about the recipient and refuses the relay.
    #    The fake session comes from a documentation IP.
    local result
    result=$(printf 'EHLO test.spfbl.net\r\nMAIL FROM:<>\r\nRCPT TO:<spfbl-relay-test@example.com>\r\nQUIT\r\n' |
        "$GW_EXIM" -bhc 192.0.2.1 2>/dev/null | grep -E '^[0-9]{3}[ -]' | tail -3)
    if echo "$result" | grep -q '^250 Accepted'; then
        gw_abort "Relay test failed: the gateway accepted mail for example.com."
    elif ! echo "$result" | grep -q 'Callout verification failed'; then
        echo "$result"
        gw_abort "The gateway could not check recipients through Postfix on port $GW_INBOUND_PORT."
    fi
    # 5. The Postfix networks must be read: they keep the original path.
    local relay
    relay=$(runuser -u "$GW_USER" -- "$GW_RELAY_SCRIPT" 2>/dev/null)
    [[ $relay == "<;"* ]] || gw_abort "The gateway could not read the Postfix mynetworks."
    echo "Gateway test passed: recipients checked by Postfix, relay closed, mynetworks relay kept."
    echo "Networks of this host (Postfix mynetworks): ${relay#<; }"
}

function gw_port25_v6() {
    # True when something listens on port 25 over IPv6.
    ss -ltnH "( sport = :25 )" 2>/dev/null | awk '{print $4}' | grep -q '^\['
}

function gw_public_check() {
    # SMTP banner through the public addresses of the host name.
    local name address banner
    name=$(gw_hostname)
    # From the DNS, as the senders see it: /etc/hosts often has only the IPv4.
    local addresses
    if command -v dig >/dev/null; then
        addresses=$( { dig +short A "$name"; dig +short AAAA "$name"; } 2>/dev/null | grep -E '^[0-9a-fA-F.:]+$' | sort -u)
    else
        addresses=$(getent ahosts "$name" 2>/dev/null | awk '$1 !~ /^::ffff:/ {print $1}' | sort -u)
    fi
    for address in $addresses; do
        banner=$(timeout 5 bash -c "exec 3<>/dev/tcp/$address/25 && head -1 <&3" 2>/dev/null | tr -d '\r')
        echo "    $address: ${banner:-no answer}"
    done
}

function gw_switch() {
    # Postfix leaves port 25 and Exim takes it, in a few seconds. If
    # anything fails, Postfix gets port 25 back.
    if [ "$GW_BACKEND" = "stalwart" ]; then
        stw_switch
        return
    fi
    local v6=false try
    gw_port25_v6 && v6=true
    if [ -n "$(gw_master_public)" ]; then
        local closed
        closed=$(gw_master_awk close) || gw_abort "The master.cf could not be read."
        printf "%s\n" "$closed" > "$POSTFIX_MASTER"
        gw_postfix_reload || gw_abort "Postfix did not accept the new master.cf."
        # postscreen holds a copy of the socket until it exits.
        for try in $(seq 1 15); do
            [ -z "$(port_owner 25)" ] && break
            sleep 1
        done
        [[ $(port_owner 25) == *master* ]] && gw_abort "Postfix did not leave port 25."
    fi
    systemctl enable spfbl-exim.service >/dev/null 2>&1
    systemctl restart spfbl-exim.service
    if ! port_listening 25 || [[ $(port_owner 25) != *exim* ]]; then
        journalctl -u spfbl-exim.service -n 10 --no-pager 2>/dev/null
        gw_abort "Exim could not take port 25."
    fi
    if $v6 && ! gw_port25_v6; then
        gw_abort "Exim is not listening on port 25 over IPv6, as Postfix was."
    fi
    echo "Port 25: Exim gateway. Postfix: 127.0.0.1:$GW_INBOUND_PORT and 127.0.0.1:$GW_LOCAL_PORT."
    echo "Port 25 through the public addresses of $(postconf -h myhostname):"
    gw_public_check
}

function gw_rollback() {
    # Postfix gets port 25 back at once. The internal ports stay, so
    # "switch" can go forward again without changing anything else.
    if [ "$GW_BACKEND" = "stalwart" ]; then
        stw_rollback
        return
    fi
    POSTFIX_MASTER="$(postconf -h config_directory)/master.cf"
    gw_installed || fail "The SPFBL gateway is not installed."
    gw_stop_exim
    if grep -q '^#SPFBL# ' "$POSTFIX_MASTER"; then
        local opened
        opened=$(sed 's/^#SPFBL# //' "$POSTFIX_MASTER")
        printf "%s\n" "$opened" > "$POSTFIX_MASTER"
    fi
    gw_postfix_reload || fail "Postfix did not accept the master.cf. Check it with \"postfix check\"."
    local try
    for try in $(seq 1 10); do
        [[ $(port_owner 25) == *master* ]] && break
        sleep 1
    done
    if [[ $(port_owner 25) == *master* ]]; then
        echo "Port 25: Postfix again. The gateway is stopped; run \"$0 switch\" to go forward."
    else
        fail "Postfix is not listening on port 25. Check the Postfix service."
    fi
    local queued
    queued=$("$GW_EXIM" -bpc 2>/dev/null)
    [ "${queued:-0}" -gt 0 ] && echo "WARNING: $queued messages wait in the gateway queue; they go out on the next switch."
    return 0
}

function gw_switched() {
    # The switch was done (and not undone by rollback).
    systemctl is-enabled --quiet spfbl-exim.service 2>/dev/null
}

function gw_ports() {
    # Internal ports in the Postfix master.cf. The panel may rewrite
    # master.cf in its updates, so it is checked every time.
    # Stalwart: no internal port before the switch (the test uses the bridge).
    [ "$GW_BACKEND" = "stalwart" ] && return 0
    if ! grep -q '^# BEGIN SPFBL$' "$POSTFIX_MASTER" || [ -n "$(gw_master_public)" ]; then
        echo "Applying the gateway ports to the Postfix master.cf."
        if gw_switched && systemctl is-active --quiet spfbl-exim.service; then
            gw_postfix_add_ports close
        else
            gw_postfix_add_ports
        fi
    fi
}

function gw_notes() {
    # What changes for the mail of this host with the gateway.
    if [ "$GW_BACKEND" = "stalwart" ]; then
        stw_notes
        return
    fi
    local relay mx address
    relay=$(runuser -u "$GW_USER" -- "$GW_RELAY_SCRIPT" 2>/dev/null)
    echo ""
    echo "Notes about the gateway on this host:"
    echo "  - Mail from the Postfix mynetworks is accepted by Exim without SPFBL checks"
    echo "    and reaches Postfix through 127.0.0.1:$GW_LOCAL_PORT, so Postfix logs it from 127.0.0.1."
    # Only when Amavis really runs (CWP installs it, but it may be off).
    if systemctl is-active --quiet amavisd 2>/dev/null || systemctl is-active --quiet amavis 2>/dev/null; then
        echo "  - Amavis sees that mail coming from 127.0.0.1 and treats it as originating"
        echo "    from this host: DKIM signing for local domains, no inbound spam scan."
    fi
    for mx in mx-br.spfbl.net mx-us.spfbl.net; do
        for address in $(getent ahosts "$mx" 2>/dev/null | awk '{print $1}' | sort -u); do
            if [[ " ${relay//;/ } " == *" $address "* ]]; then
                echo "  - $mx (SPFBL MX Gateway) is in mynetworks: its mail was already filtered"
                echo "    by SPFBL and is delivered without a second check."
                break
            fi
        done
    done
    echo "  - The original IP of each connection is in $GW_LOG_DIR/mainlog."
    echo "  - To give port 25 back to Postfix at any time: $0 rollback"
}

function gw_apply() {
    # Install and update: internal ports, tests and the port 25 switch.
    gw_ports
    gw_test
    gw_switch
}

function gw_uninstall() {
    POSTFIX_MASTER="$(postconf -h config_directory 2>/dev/null)/master.cf"
    gw_state_file
    if [ "$GW_BACKEND" = "stalwart" ]; then
        GW_LOCAL_PORT="$GW_INBOUND_PORT"
        stw_find && stw_port_file
    fi
    sigs_uninstall
    local keep=false clamav
    clamav=$(state_get CLAMAV_PACKAGES)
    if gw_installed; then
        # Delivers what is waiting while Postfix still listens on the internal ports.
        "$GW_EXIM" -q 2>/dev/null
        local frozen
        frozen=$("$GW_DIR/bin/exiqgrep" -z -c 2>/dev/null | grep -o '^[0-9]*')
        if [ "${frozen:-0}" -gt 0 ]; then
            local backup="$GW_BACKUP_DIR/spool-$(date +%Y%m%d%H%M%S).tar.gz"
            mkdir -p "$GW_BACKUP_DIR"
            tar -czf "$backup" -C "$GW_DIR" spool
            echo "WARNING: $frozen held messages were saved in $backup."
        fi
    fi
    rm -f "$GW_BACKUP_DIR"/*.pre-switch-spfbl
    ls -A "$GW_BACKUP_DIR" 2>/dev/null | grep -q . && keep=true
    gw_stop_exim
    systemctl disable --now spfbl-exim-maint.timer spfbl-postfix-guard.path 2>/dev/null
    # A test daemon started by hand (exim -bd -oX <port> -oP <file>).
    local pidfile
    for pidfile in /run/spfbl-exim-test.pid "$GW_VAR_DIR"/*.pid; do
        [ -f "$pidfile" ] && kill "$(cat "$pidfile")" 2>/dev/null && rm -f "$pidfile"
    done
    if [ "$GW_BACKEND" = "stalwart" ]; then
        # Port 25 back to Stalwart and its original settings, before GW_DIR goes.
        if [ -n "$STW_PORT_FILE" ]; then
            stw_open || echo "WARNING: Stalwart is not on port 25. Check $STW_PORT_FILE and run \"docker compose up -d\" for $STW_SERVICE."
            rm -f "$STW_PORT_FILE.rewritten-spfbl"
            stw_wait_http
        else
            echo "WARNING: the Stalwart container or its Compose file was not found: put the port 25 mapping back by hand."
        fi
        stw_settings_back
    elif [ -f "$POSTFIX_MASTER" ]; then
        gw_postfix_restore || echo "WARNING: Postfix did not accept the master.cf. Check it with \"postfix check\"."
    fi
    rm -f "$POSTFIX_MASTER.bak-spfbl" "$POSTFIX_MASTER.pre-switch-spfbl"
    if command -v selinuxenabled >/dev/null && selinuxenabled && command -v semanage >/dev/null; then
        semanage port -d -t smtp_port_t -p tcp "$GW_INBOUND_PORT" 2>/dev/null
        semanage port -d -t smtp_port_t -p tcp "$GW_LOCAL_PORT" 2>/dev/null
    fi
    # The whole manual installation of Exim, including the layout of version 2.1.
    local unit
    for unit in spfbl-exim.service spfbl-exim-maint.service spfbl-exim-maint.timer spfbl-postfix-guard.service spfbl-postfix-guard.path; do
        rm -f "/etc/systemd/system/$unit"
    done
    rm -f "$POSTFIX_MASTER.rewritten-spfbl" /run/spfbl-postfix-guard.lock
    gw_csf_ignore remove
    gw_clamd_apparmor remove
    rm -f "$GW_OLD_TLS_CRON" "$GW_OLD_LOGROTATE"
    systemctl daemon-reload
    local tool
    for tool in exim exiqgrep; do
        [ "$(readlink "/usr/local/sbin/$tool")" = "$GW_DIR/bin/$tool" ] && rm -f "/usr/local/sbin/$tool"
    done
    if $keep; then
        # Only the backups of held messages stay.
        find "$GW_DIR" -mindepth 1 -maxdepth 1 ! -name "$(basename "$GW_BACKUP_DIR")" -exec rm -rf {} +
        echo "The backups of held messages stay in $GW_BACKUP_DIR."
    else
        rm -rf "$GW_DIR"
        rmdir /opt/spfbl 2>/dev/null
    fi
    rm -rf "$GW_OLD_LOG_DIR" /run/spfbl-exim
    # The clamd user leaves the group first: userdel only removes a
    # group without other members. userdel also takes spfbl-exim out of
    # the group of the clamd socket.
    local member
    for member in $(getent group "$GW_USER" | cut -d: -f4 | tr ',' ' '); do
        gpasswd -d "$member" "$GW_USER" >/dev/null 2>&1
    done
    getent passwd "$GW_USER" >/dev/null && userdel "$GW_USER"
    getent group "$GW_USER" >/dev/null && groupdel "$GW_USER"
    if [ "$clamav" = "installed" ]; then
        if command -v dpkg >/dev/null; then
            NEEDRESTART_SUSPEND=1 DEBIAN_FRONTEND=noninteractive apt-get remove --yes clamav clamav-daemon clamav-freshclam
        else
            dnf remove -y clamav clamd clamav-update 2>/dev/null || yum remove -y clamav clamd clamav-update
        fi
    fi
    rm -f "$EXIM_STATE" "$GW_OLD_STATE"
    if [ "$GW_BACKEND" != "stalwart" ] && [[ $(port_owner 25) != *master* ]] && ! postfix status >/dev/null 2>&1; then
        # A reload that found port 25 still busy stops the Postfix master.
        postfix start >/dev/null 2>&1
        port_listening 25 >/dev/null 2>&1
    fi
    if [ "$GW_BACKEND" = "stalwart" ]; then
        if [[ $(port_owner 25) == *docker-proxy* ]]; then
            echo "Stalwart is back on port 25."
        else
            echo "WARNING: Stalwart is not listening on port 25. Check its container and the Compose port mapping."
        fi
    elif [[ $(port_owner 25) == *master* ]]; then
        echo "Postfix is back on port 25."
    else
        echo "WARNING: Postfix is not listening on port 25. Check the Postfix service."
    fi
}

###########################################################################
# Commands
###########################################################################

###########################################################################
# SPFBL client configuration (/etc/spfbl/spfbl.conf)
###########################################################################

function conf_value() {
    # Value of a parameter in spfbl.conf, without quotes.
    [ -r "$SPFBL_CONF" ] || return 0
    awk -v n="$1" 'index($0, n "=") == 1 { v = substr($0, length(n) + 2); gsub(/^"|"$/, "", v); print v }' "$SPFBL_CONF" | tail -1
}

function conf_key_valid() {
    [[ "$1" =~ ^spfbl_[A-Za-z0-9_-]{52}$ ]]
}

function conf_key_refused() {
    # The last registration was refused because of the key (revoked,
    # expired or invalid), and not because of the IP or the hostname.
    case "$REG_BODY" in
        *INVALID_KEY*|*KEY_REVOKED*|"KEY REQUIRED") return 0 ;;
        *) return 1 ;;
    esac
}

CONF_TRIES=0

function conf_new_key() {
    # 2.16: the key was refused. With a terminal, asks for a new one
    # (without echo) and puts it in CONF_KEY; up to 3 keys per run, so a
    # mistake does not go on adding failures from this IP. Enter cancels.
    # Without a terminal, says how to give another key. Nothing is
    # written here: conf_write runs only after SPFBL accepts the key.
    if ! (exec < /dev/tty) 2> /dev/null; then
        echo "To use another key, remove the SPFBL_KEY line from $SPFBL_CONF"
        echo "and run again, or run with SPFBL_KEY=... in the environment."
        return 1
    fi
    local key
    while [ "$CONF_TRIES" -lt 3 ]; do
        CONF_TRIES=$((CONF_TRIES + 1))
        read -rs -p "New SPFBL access key (Enter to cancel): " key < /dev/tty
        echo ""
        if [ -z "$key" ]; then
            echo "No new SPFBL access key given."
            return 1
        elif conf_key_valid "$key"; then
            CONF_KEY="$key"
            return 0
        fi
        echo "This is not a valid SPFBL access key (spfbl_..., 58 characters)."
    done
    echo "Too many attempts. Check the key in the SPFBL panel and run again."
    return 1
}

function conf_group() {
    # Group of the MTA user, which runs spfbl.sh: from the running Exim
    # processes (cPanel mailnull, DirectAdmin mail, Debian-exim, gateway).
    if [ -n "$SPFBL_GROUP" ]; then
        getent group "$SPFBL_GROUP" > /dev/null || fail "The group $SPFBL_GROUP does not exist."
        echo "$SPFBL_GROUP"
        return
    fi
    # By the numeric GID: the ps group column cuts long names
    # ("Debian-exim" becomes "Debian-+").
    local gid name
    gid=$(ps -eo egid=,comm= 2> /dev/null | awk '$2 ~ /^exim/ && $1 != 0 { print $1 }' | sort -u | head -1)
    if [ -n "$gid" ]; then
        getent group "$gid" | cut -d: -f1
        return
    fi
    # Exim not running (yet): the group of the panel, if it exists.
    case "$PANEL" in
        gateway) name="$GW_USER" ;;
        cpanel) name="mailnull" ;;
        directadmin) name="mail" ;;
        exim) name="Debian-exim" ;;
    esac
    for name in $name exim Debian-exim; do
        if getent group "$name" > /dev/null; then
            echo "$name"
            return
        fi
    done
}

function conf_register() {
    # POST /client/ over IPv4 ($1 = 4) or IPv6 ($1 = 6). The key and the
    # hostname go through file descriptor 3: never on the command line.
    # "X-SPFBL-Interface: probe": a refusal only comes back as the answer,
    # with no refused server on the panel and no alert, because this
    # script picks the protocol that passed (IP_VERSION) by itself.
    local out
    out=$(curl -"$1" -s --connect-timeout 10 -m 60 -X POST -w '\n%{http_code}' -K /dev/fd/3 \
        -H "X-SPFBL-Interface: probe" "$SPFBL_SERVER/client/" 2> /dev/null \
        3<<< "header = \"Authorization: Bearer $CONF_KEY\""$'\n'"header = \"X-SPFBL-Hostname: $CONF_HOSTNAME\"")
    REG_CODE=${out##*$'\n'}
    REG_BODY=${out%$'\n'*}
    REG_BODY=${REG_BODY%%$'\n'*}
}

function conf_reason() {
    # Explanation of a refused registration.
    case "$REG_BODY" in
        "INVALID FQDN NO_ADDRESS")
            echo "the hostname $CONF_HOSTNAME has no $2 record in DNS." ;;
        "INVALID FQDN IP_MISMATCH")
            echo "the $2 record of $CONF_HOSTNAME does not contain the $3 of this server." ;;
        "INVALID FQDN GENERIC")
            echo "$CONF_HOSTNAME is a generic provider name. Set a hostname of its own on this server." ;;
        "INVALID FQDN RESERVED_IP")
            echo "this server reaches SPFBL from a private or reserved IP." ;;
        "INVALID FQDN"*)
            echo "the hostname $CONF_HOSTNAME is invalid." ;;
        *INVALID_KEY*|"KEY REQUIRED")
            echo "the SPFBL access key is invalid." ;;
        *KEY_REVOKED*)
            echo "the SPFBL access key was revoked or expired. Create a new one in the SPFBL panel." ;;
        *BANNED*)
            echo "too many failures from this IP. Wait a few minutes and try again." ;;
        *)
            echo "unexpected answer (HTTP $REG_CODE)." ;;
    esac
}

function conf_fix_group() {
    # After the MTA is installed or rebuilt: the group of spfbl.conf may
    # not exist when "config" ran (gateway Exim built afterwards).
    [ -f "$SPFBL_CONF" ] || return 0
    local group
    group=$(conf_group)
    if [ -n "$group" ] && [ "$(stat -c %G "$SPFBL_CONF")" != "$group" ]; then
        chown "root:$group" "$SPFBL_CONF" && chmod 640 "$SPFBL_CONF" && \
            echo "$SPFBL_CONF readable by the group $group."
    fi
}

function spfbl_is_maintenance() {
    # Is the SPFBL monitor in a maintenance window? No answer: no.
    local status
    status=$(curl -s -f --connect-timeout 3 -m 5 -H "Authorization: Bearer $HETRIX_KEY" "$HETRIX_URL" 2> /dev/null)
    [[ $status =~ \"monitor_status\"[[:space:]]*:[[:space:]]*\"maint\" ]]
}

function spfbl_unavailable_code() {
    # HTTP codes of SPFBL not answering (no route, proxy, Cloudflare).
    [[ "$1" =~ ^(000|502|503|504|52[0-9]|530)$ ]]
}

function spfbl_unavailable() {
    # SPFBL did not answer: scheduled maintenance or communication failure.
    # The customer only has to try again later. On "update" (CONF_SOFT=1)
    # it goes on querying by IP; elsewhere nothing is changed.
    if spfbl_is_maintenance; then
        echo "SPFBL is under scheduled maintenance (https://status.spfbl.net)."
        echo "Try again in a few minutes."
    else
        echo "SPFBL did not answer. Check the connection of this server to"
        echo "$SPFBL_SERVER and try again in a few minutes."
    fi
    if [ -n "$CONF_SOFT" ]; then
        echo "Going on without $SPFBL_CONF: spfbl.sh keeps querying by IP."
        echo "Run \"$0 config\" later to use the SPFBL access key."
        # The end of the run offers the connection diagnosis.
        DIAG_SUGGEST=1
        return 1
    fi
    echo "Nothing was changed."
    exit 1
}

###########################################################################
# Connection diagnosis
###########################################################################

# Name queried by every step that talks to SPFBL.
DIAG_HOST="matrix.spfbl.net"
# Probable causes found by "diagnose", for the summary.
DIAG_PROBLEMS=()
# Set when a step could not reach SPFBL but the run went on (update
# querying by IP): the end of the run offers the diagnosis as well.
DIAG_SUGGEST=""
# Verb of the run, for the failure message (install or update).
DIAG_ACTION=""

function diag_problem() {
    # One probable cause and what to do, kept for the summary.
    DIAG_PROBLEMS+=("$1")
    echo "   PROBLEM: $1"
}

function diag_now() {
    # Milliseconds since the epoch.
    echo $(( $(date +%s%N) / 1000000 ))
}

function diag_ipv4_in() {
    # Is the IPv4 $1 inside the CIDR $2?
    local ip=$1 net=${2%/*} bits=${2#*/} a b c d x y mask
    [[ $ip =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
    IFS=. read -r a b c d <<< "$ip"
    x=$(( (a << 24) | (b << 16) | (c << 8) | d ))
    IFS=. read -r a b c d <<< "$net"
    y=$(( (a << 24) | (b << 16) | (c << 8) | d ))
    mask=$(( (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF ))
    [ $(( x & mask )) -eq $(( y & mask )) ]
}

function diag_cloudflare() {
    # Is $1 a Cloudflare IP? matrix.spfbl.net is always behind Cloudflare:
    # another IP means /etc/hosts or a DNS server answering something else.
    local ip=$1 cidr
    if [[ $ip == *:* ]]; then
        [[ ${ip,,} =~ ^(2400:cb00|2606:4700|2803:f800|2405:b500|2405:8100|2c0f:f248|2a06:98c[0-7]): ]]
        return
    fi
    for cidr in 173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 \
        141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 \
        197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 \
        104.24.0.0/14 172.64.0.0/13 131.0.72.0/22; do
        diag_ipv4_in "$ip" "$cidr" && return 0
    done
    return 1
}

function diag_resolvers() {
    # DNS servers this host really uses. With systemd-resolved, the stub
    # 127.0.0.53 of /etc/resolv.conf hides the real ones, listed in
    # /run/systemd/resolve/resolv.conf.
    local file=/etc/resolv.conf
    if grep -qE '^[[:space:]]*nameserver[[:space:]]+127\.0\.0\.53' /etc/resolv.conf 2> /dev/null \
            && [ -r /run/systemd/resolve/resolv.conf ]; then
        file=/run/systemd/resolve/resolv.conf
    fi
    awk '$1 == "nameserver" && $2 != "" {print $2}' "$file" 2> /dev/null | awk '!seen[$0]++'
}

function diag_dns_query() {
    # Asks the DNS server $1 for the A record of matrix.spfbl.net, waiting
    # 3 seconds at most. Output: OK <answers>, EMPTY, ERROR <status> or
    # TIMEOUT. With dig when present; otherwise a raw query over UDP made
    # by bash itself, so it works before the dependencies are installed.
    local server=$1 out status answers
    if command -v dig > /dev/null; then
        out=$(dig @"$server" "$DIAG_HOST" A +time=3 +tries=1 2> /dev/null) || { echo "TIMEOUT"; return; }
        status=$(grep -o 'status: [A-Z]*' <<< "$out" | head -n 1 | cut -d' ' -f2)
        answers=$(awk '!/^;/ && $4 == "A"' <<< "$out" | wc -l)
        if [ -z "$status" ]; then
            echo "TIMEOUT"
        elif [ "$status" != "NOERROR" ]; then
            echo "ERROR $status"
        elif [ "$answers" -gt 0 ]; then
            echo "OK $answers"
        else
            echo "EMPTY"
        fi
        return
    fi
    # Header (ID, recursion desired, 1 question) and the question
    # matrix.spfbl.net IN A. The answer header: byte 4 has the status
    # (RCODE) and bytes 7-8 the number of answers.
    local reply bytes
    reply=$( { exec 3<> "/dev/udp/$server/53" || exit 1
        printf '\x53\x50\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06matrix\x05spfbl\x03net\x00\x00\x01\x00\x01' >&3
        timeout 3 dd bs=512 count=1 <&3 2> /dev/null | od -An -tu1 -N12; } 2> /dev/null )
    read -r -a bytes <<< "$reply"
    if [ "${#bytes[@]}" -lt 12 ]; then
        echo "TIMEOUT"
    elif [ $(( bytes[3] & 15 )) -ne 0 ]; then
        case $(( bytes[3] & 15 )) in
            2) echo "ERROR SERVFAIL" ;;
            3) echo "ERROR NXDOMAIN" ;;
            5) echo "ERROR REFUSED" ;;
            *) echo "ERROR RCODE$(( bytes[3] & 15 ))" ;;
        esac
    elif [ $(( bytes[6] * 256 + bytes[7] )) -gt 0 ]; then
        echo "OK $(( bytes[6] * 256 + bytes[7] ))"
    else
        echo "EMPTY"
    fi
}

function diag_https() {
    # HTTPS to matrix.spfbl.net on the IP $2 over IPv$1, with no DNS in the
    # way (--resolve). Output: "<curl exit> <HTTP code> <seconds to
    # connect> <body>"; the headers go to the file $3 (clock check).
    local version=$1 ip=$2 headers=$3 target out rc
    target=$ip
    [ "$version" = "6" ] && target="[$ip]"
    out=$(curl -"$version" -s --connect-timeout 5 -m 15 -D "$headers" \
        --resolve "$DIAG_HOST:443:$target" -w '\n%{http_code} %{time_connect}' \
        "https://$DIAG_HOST/whatsmyip/" 2> /dev/null)
    rc=$?
    echo "$rc ${out##*$'\n'} $(head -n 1 <<< "${out%$'\n'*}" | tr -cd '0-9a-fA-F:.')"
}

function diag_curl_error() {
    # Meaning of a curl exit code in the HTTPS test.
    case "$1" in
        5) echo "the proxy could not be resolved" ;;
        6) echo "the name could not be resolved" ;;
        7) echo "the connection was refused or there is no route" ;;
        28) echo "no answer in time (timeout)" ;;
        35) echo "the TLS handshake failed" ;;
        51|60) echo "the certificate could not be verified" ;;
        52|56) echo "the connection was closed with no answer" ;;
        *) echo "curl error $1" ;;
    esac
}

function diagnose() {
    # Read-only diagnosis of the connection of this host to SPFBL: the same
    # path of every step of the installer and of spfbl.sh. Nothing is
    # changed. Exit code 0 with no problem found, 1 otherwise.
    DIAG_PROBLEMS=()
    local line ip start ms result server servers count
    echo "SPFBL Irondome $IRONDOME_VERSION - connection diagnosis (nothing is changed)"
    echo ""

    # 1. /etc/hosts: a line for *.spfbl.net overrides DNS for good,
    # usually with an old IP from before Cloudflare.
    echo "[1/7] /etc/hosts"
    line=$(grep -Ev '^[[:space:]]*#' /etc/hosts 2> /dev/null | grep -Ei '(^|[[:space:]])([a-z0-9-]+\.)*spfbl\.net([[:space:]]|$)')
    if [ -n "$line" ]; then
        echo "   $line"
        diag_problem "/etc/hosts fixes an IP for spfbl.net. Remove that line: DNS gives the right IPs."
    else
        echo "   OK: no line for spfbl.net."
    fi

    # 2. Each DNS server alone: a dead one makes every lookup wait for
    # its timeout before the next one answers.
    echo "[2/7] DNS servers"
    servers=$(diag_resolvers)
    if [ -z "$servers" ]; then
        diag_problem "No DNS server (nameserver) in /etc/resolv.conf."
    fi
    for server in $servers; do
        start=$(diag_now)
        result=$(diag_dns_query "$server")
        ms=$(( $(diag_now) - start ))
        case "$result" in
            OK*)
                echo "   $server: OK (${ms} ms)"
                [ "$ms" -gt 1000 ] && diag_problem "The DNS server $server is slow (${ms} ms). Check it or replace it in /etc/resolv.conf."
                ;;
            TIMEOUT)
                echo "   $server: no answer"
                diag_problem "The DNS server $server does not answer. Fix it or remove it from /etc/resolv.conf: every lookup waits for it before the next one."
                ;;
            EMPTY)
                echo "   $server: empty answer"
                diag_problem "The DNS server $server has no address for $DIAG_HOST. Check its filters or replace it."
                ;;
            *)
                echo "   $server: ${result#ERROR }"
                diag_problem "The DNS server $server answers ${result#ERROR } for $DIAG_HOST. Check it or replace it."
                ;;
        esac
    done
    line=$(grep -E '^[[:space:]]*options' /etc/resolv.conf 2> /dev/null)
    [ -n "$line" ] && echo "   /etc/resolv.conf: $line"

    # 3. The lookup of the system (/etc/hosts and DNS, in the order of
    # /etc/nsswitch.conf), as curl does it.
    echo "[3/7] Name resolution of this host"
    local ips4="" ips6=""
    start=$(diag_now)
    ips4=$(timeout 30 getent ahostsv4 "$DIAG_HOST" 2> /dev/null | awk '{print $1}' | awk '!seen[$0]++')
    ms=$(( $(diag_now) - start ))
    if [ -z "$ips4" ]; then
        echo "   IPv4: not resolved (${ms} ms)"
        diag_problem "This host cannot resolve $DIAG_HOST. Check the DNS servers above."
    else
        echo "   IPv4: $(echo $ips4) (${ms} ms)"
        [ "$ms" -gt 2000 ] && diag_problem "Resolving $DIAG_HOST takes ${ms} ms: the installer gives up after 10 seconds counting the lookup. A DNS server above is dead or slow."
        for ip in $ips4; do
            diag_cloudflare "$ip" || diag_problem "$DIAG_HOST resolves to $ip, which is not an SPFBL (Cloudflare) IP. Check /etc/hosts and the DNS servers."
        done
    fi
    ips6=$(timeout 30 getent ahostsv6 "$DIAG_HOST" 2> /dev/null | awk '{print $1}' | grep ':' | grep -v '^::ffff:' | awk '!seen[$0]++')
    if [ -n "$ips6" ]; then
        echo "   IPv6: $(echo $ips6)"
    else
        echo "   IPv6: not resolved"
    fi

    # 4. HTTPS straight to each IP: tells the network apart from DNS.
    echo "[4/7] HTTPS to $DIAG_HOST"
    local headers ok4="" ok6="" rc code connect body skew remote
    headers=$(mktemp)
    [ -z "$ips4" ] && echo "   IPv4: not tested (name not resolved)."
    for ip in $ips4; do
        read -r rc code connect body <<< "$(diag_https 4 "$ip" "$headers")"
        if [ "$rc" = "0" ] && [[ $body =~ ^[0-9.]+$|: ]]; then
            ok4=1
            echo "   IPv4 $ip: OK (${connect}s), this host goes out as $body"
        elif [ "$rc" = "0" ] && [[ $code =~ ^(52[0-9]|530|502|503|504)$ ]]; then
            echo "   IPv4 $ip: HTTP $code from Cloudflare"
        elif [ "$rc" = "0" ]; then
            echo "   IPv4 $ip: HTTP $code"
        else
            echo "   IPv4 $ip: $(diag_curl_error "$rc")"
        fi
        [ -n "$ok4" ] && break
    done
    if [ -n "$ips6" ] && ip -6 route get 2606:4700::1 > /dev/null 2>&1; then
        for ip in $ips6; do
            read -r rc code connect body <<< "$(diag_https 6 "$ip" "$headers")"
            if [ "$rc" = "0" ] && [[ $body =~ ^[0-9.]+$|: ]]; then
                ok6=1
                echo "   IPv6 $ip: OK (${connect}s), this host goes out as $body"
            elif [ "$rc" = "0" ]; then
                echo "   IPv6 $ip: HTTP $code"
            else
                echo "   IPv6 $ip: $(diag_curl_error "$rc")"
            fi
            [ -n "$ok6" ] && break
        done
        [ -z "$ok6" ] && echo "   IPv6 has a route here but does not reach SPFBL: the queries will use IPv4."
    else
        echo "   IPv6: no route on this host (the queries use IPv4)."
    fi
    if [ -z "$ok4" ] && [ -z "$ok6" ]; then
        if [ -n "$ips4$ips6" ]; then
            if [[ $code =~ ^(52[0-9]|530|502|503|504)$ ]]; then
                if spfbl_is_maintenance; then
                    diag_problem "SPFBL is under scheduled maintenance (https://status.spfbl.net). Try again in a few minutes."
                else
                    diag_problem "Cloudflare answers, but SPFBL does not (HTTP $code). Try again in a few minutes."
                fi
            elif [ "$rc" = "51" ] || [ "$rc" = "60" ]; then
                diag_problem "The certificate of $DIAG_HOST could not be verified. Check the clock of this host and update the CA certificates (ca-certificates)."
            elif [ "$rc" = "35" ]; then
                diag_problem "The TLS handshake with $DIAG_HOST fails. A proxy or firewall inspecting HTTPS, or a very old OpenSSL, is in the way."
            else
                diag_problem "This host does not reach $DIAG_HOST on port 443 ($(diag_curl_error "$rc")). Allow outgoing TCP 443 in the firewall."
            fi
        fi
    fi

    # 5. Clock: a wrong date breaks TLS and the signatures of the updates.
    echo "[5/7] Clock"
    remote=$(grep -i '^date:' "$headers" 2> /dev/null | head -n 1 | cut -d' ' -f2- | tr -d '\r')
    rm -f "$headers"
    if [ -n "$remote" ] && remote=$(date -d "$remote" +%s 2> /dev/null); then
        skew=$(( $(date +%s) - remote ))
        if [ "${skew#-}" -gt 300 ]; then
            echo "   This host is ${skew}s off SPFBL."
            diag_problem "The clock of this host is ${skew#-} seconds off. Turn on NTP: timedatectl set-ntp true"
        else
            echo "   OK: ${skew}s off SPFBL."
        fi
    else
        echo "   Not checked: no answer from SPFBL. Local time: $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
    fi

    # 6. Proxy and firewall: curl follows https_proxy and ~/.curlrc; CSF
    # blocks outgoing ports not listed in TCP_OUT.
    echo "[6/7] Proxy and firewall"
    count=0
    local proxies
    proxies=$(printf '%s\n' "${https_proxy:-}" "${HTTPS_PROXY:-}" "${all_proxy:-}" "${ALL_PROXY:-}" | awk 'NF && !seen[$0]++')
    for line in $proxies; do
        echo "   curl goes through the proxy $line (environment)."
        count=1
    done
    if grep -qiE '^[[:space:]]*-?-?(proxy|x)[[:space:]=]' ~/.curlrc 2> /dev/null; then
        echo "   ~/.curlrc sets a proxy for curl."
        count=1
    fi
    [ "$count" = "0" ] && echo "   No proxy for curl."
    if [ -f /etc/csf/csf.conf ]; then
        line=$(grep -E '^[[:space:]]*TCP_OUT[[:space:]]*=' /etc/csf/csf.conf | head -n 1)
        if [[ $line =~ [\",]443[\",] ]]; then
            echo "   CSF: outgoing TCP 443 allowed."
        else
            echo "   CSF: $line"
            diag_problem "CSF does not allow outgoing TCP 443 (TCP_OUT). Add 443 to TCP_OUT in /etc/csf/csf.conf and run: csf -r"
        fi
    fi

    # 7. GitHub: install and update download the SPFBL client from there.
    echo "[7/7] Downloads (raw.githubusercontent.com)"
    start=$(diag_now)
    code=$(curl -s -o /dev/null --connect-timeout 10 -m 30 -w '%{http_code}' "$GITHUB_SPFBL/spfbl.sh" 2> /dev/null)
    rc=$?
    ms=$(( $(diag_now) - start ))
    if [ "$code" = "200" ]; then
        echo "   OK (${ms} ms)"
    elif [ "$rc" != "0" ]; then
        echo "   $(diag_curl_error "$rc")"
        diag_problem "This host does not download from raw.githubusercontent.com ($(diag_curl_error "$rc")). Check DNS and outgoing TCP 443."
    else
        echo "   HTTP $code"
        diag_problem "raw.githubusercontent.com answers HTTP $code. Try again in a few minutes."
    fi

    echo ""
    if [ "${#DIAG_PROBLEMS[@]}" -eq 0 ]; then
        echo "No problem found in the connection of this host to SPFBL."
        echo "If the failure goes on, send this output to $CONTACT_EMAIL."
        return 0
    fi
    echo "Probable cause$([ "${#DIAG_PROBLEMS[@]}" -gt 1 ] && echo "s"):"
    for line in "${DIAG_PROBLEMS[@]}"; do
        echo " - $line"
    done
    echo "After fixing it, run this script again. Questions: $CONTACT_EMAIL"
    return 1
}

function diag_offer() {
    # EXIT trap of install and update. After a failure, or a step that
    # could not reach SPFBL while the run went on, offers the connection
    # diagnosis. Interrupted (Ctrl+C) or no terminal: only how to run it.
    local status=$1 answer
    trap - EXIT
    if [ "$status" -ge 128 ] || { [ "$status" -eq 0 ] && [ -z "$DIAG_SUGGEST" ]; }; then
        exit "$status"
    fi
    echo ""
    if [ "$status" -ne 0 ]; then
        echo "It was not possible to $DIAG_ACTION the SPFBL Irondome."
    else
        echo "The SPFBL Irondome was updated, but this host could not reach SPFBL."
    fi
    if (exec < /dev/tty) 2> /dev/null; then
        read -r -p "Would you like a diagnosis of the connection to SPFBL? [Y/n] " answer < /dev/tty
        case "$answer" in
            n|N|no|NO)
                echo "To run it later: $0 diagnose" ;;
            *)
                echo ""
                diagnose ;;
        esac
    else
        echo "To diagnose the connection to SPFBL: $0 diagnose"
    fi
    exit "$status"
}

function client_check() {
    # SPFBL client installed: "spfbl version" must answer. Exit 26
    # (maintenance), 2 (timeout) and 3 (out of service) are SPFBL not
    # answering, not a refusal of this server.
    local rc
    "$SPFBL_CLIENT" version
    rc=$?
    if [ "$rc" = "0" ]; then
        return 0
    elif [ "$rc" = "26" ] || [ "$rc" = "2" ] || [ "$rc" = "3" ]; then
        CONF_SOFT="" spfbl_unavailable
    else
        access_denied
    fi
}

function conf_abort() {
    # Failure of the SPFBL client configuration. On "config", "install" and
    # "prepare" it stops everything; on "update" (CONF_SOFT=1) it goes on
    # without spfbl.conf, with spfbl.sh querying by IP as before.
    [ -n "$1" ] && echo "$1"
    if [ -n "$CONF_SOFT" ]; then
        echo "Going on without $SPFBL_CONF: spfbl.sh keeps querying by IP."
        echo "Run \"$0 config\" later to use the SPFBL access key."
        return 1
    fi
    echo "Nothing was changed."
    exit 1
}

function conf_write() {
    # Writes the file in one step: root:<MTA group>, mode 0640. Other
    # parameters already in the file are kept.
    local group="$1" temp="$SPFBL_CONF.tmp"
    mkdir -p "$SPFBL_CONF_DIR"
    chmod 755 "$SPFBL_CONF_DIR"
    (
        umask 077
        {
            echo "# SPFBL client configuration, read by spfbl.sh 3.06 or newer."
            echo "# Written by spfbl.irondome.sh config and kept on updates."
            echo "SPFBL_KEY=$CONF_KEY"
            [ -n "$CONF_IP_VERSION" ] && echo "IP_VERSION=$CONF_IP_VERSION"
            if [ -f "$SPFBL_CONF" ]; then
                # Other parameters; grep finding none is not an error.
                grep -vE '^(#|SPFBL_KEY=|SPFBL_HOSTNAME=|IP_VERSION=)' "$SPFBL_CONF" | grep -v '^[[:space:]]*$' || true
            fi
        } > "$temp"
    ) || fail "Could not write $temp."
    if ! chown "root:${group:-root}" "$temp"; then
        rm -f "$temp"
        fail "Could not set the group ${group:-root} on $SPFBL_CONF. Run again with SPFBL_GROUP=<group of the MTA user>."
    fi
    chmod 640 "$temp"
    mv -f "$temp" "$SPFBL_CONF"
}

function conf_hostname_check() {
    # Hostname: the one in use by the kernel, the same that spfbl.py reads on
    # every query. It must be the FQDN of this server. Checked before anything
    # is installed or asked for, because nothing else works without it.
    local reason
    CONF_HOSTNAME=$(tr 'A-Z' 'a-z' < /proc/sys/kernel/hostname 2> /dev/null)
    [ -n "$CONF_HOSTNAME" ] || CONF_HOSTNAME=$(hostname 2> /dev/null | tr 'A-Z' 'a-z')
    if [ -z "$CONF_HOSTNAME" ]; then
        reason="this server has no hostname set"
    elif [[ ! "$CONF_HOSTNAME" == *.* ]]; then
        reason="\"$CONF_HOSTNAME\" has no domain: it is a short name, not a FQDN"
    elif [[ ! "$CONF_HOSTNAME" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]]; then
        reason="\"$CONF_HOSTNAME\" is not a valid domain name: it may hold only letters, digits, hyphen and dot, and it cannot begin or end with a hyphen or a dot"
    else
        return 0
    fi
    echo "The hostname of this server is not usable: $reason."
    echo ""
    echo "Why SPFBL Irondome needs a FQDN as the hostname:"
    echo " - every query sends this name as the identity of this server, and the"
    echo "   SPFBL panel registers the server under it;"
    echo " - the registration is only validated when the A record of that name"
    echo "   (and the AAAA record, with IPv6) answers with the IP of this server,"
    echo "   and a short name cannot be resolved in DNS at all;"
    echo " - Exim uses the same name as the HELO it announces, and other mail"
    echo "   servers reject a HELO that is not a FQDN."
    echo ""
    echo "How to fix it, as root:"
    echo " 1. point an A record (and AAAA, with IPv6) to the IP of this server;"
    echo " 2. hostnamectl set-hostname mx.example.com"
    echo " 3. put the same name in /etc/hosts, beside the IP of this server;"
    echo " 4. run this installer again."
    conf_abort ""
    return 1
}

function config() {
    command -v curl > /dev/null || { conf_abort "curl is required."; return 1; }
    # Key: the environment one, the one in the file, or asked for.
    CONF_KEY="$SPFBL_KEY"
    if [ -z "$CONF_KEY" ]; then
        CONF_KEY=$(conf_value SPFBL_KEY)
        [ -n "$CONF_KEY" ] && echo "Keeping the SPFBL access key already in $SPFBL_CONF."
    fi
    if [ -z "$CONF_KEY" ]; then
        if ! (exec < /dev/tty) 2> /dev/null; then
            conf_abort "No SPFBL access key and no terminal to ask for it. Run again with SPFBL_KEY=... in the environment."
            return 1
        fi
        echo "Create an access key in the SPFBL panel (Access keys) for this server."
        [ -n "$CONF_SOFT" ] && echo "Press Enter without a key to go on querying by IP."
        read -rs -p "SPFBL access key: " CONF_KEY < /dev/tty
        echo ""
        if [ -z "$CONF_KEY" ]; then
            conf_abort "No SPFBL access key given."
            return 1
        fi
    fi
    if ! conf_key_valid "$CONF_KEY"; then
        conf_abort "This is not a valid SPFBL access key (spfbl_..., 58 characters)."
        return 1
    fi
    conf_hostname_check || return 1
    echo "Hostname of this server: $CONF_HOSTNAME"
    # Registration over IPv4 and IPv6. HTTP 000: no route for that protocol.
    # 2.16: a key refused as revoked, expired or invalid is asked again
    # (conf_new_key) and the registration starts over with the new one.
    local ok4 ok6 msg4 msg6 code4
    while true; do
    ok4="" ok6="" msg4="" msg6=""
    conf_register 4
    code4="$REG_CODE"
    if [ "$REG_CODE" != "000" ] && spfbl_unavailable_code "$REG_CODE"; then
        spfbl_unavailable
        return 1
    elif [ "$REG_CODE" = "403" ] || [ "$REG_CODE" = "429" ]; then
        # Key refused or IP banned: the same for IPv6. Nothing is changed.
        echo "Refused: $(conf_reason)"
        if conf_key_refused && conf_new_key; then
            continue
        fi
        conf_abort ""
        return 1
    elif [ "$REG_CODE" = "200" ]; then
        ok4=1
        echo "IPv4: $REG_BODY"
    elif [ "$REG_CODE" = "000" ]; then
        echo "IPv4: no connection to $SPFBL_SERVER."
    else
        msg4=$(conf_reason 4 A IPv4)
        echo "IPv4: refused: $msg4"
    fi
    conf_register 6
    if [ "$REG_CODE" != "000" ] && spfbl_unavailable_code "$REG_CODE"; then
        spfbl_unavailable
        return 1
    elif [ "$code4" = "000" ] && { [ "$REG_CODE" = "403" ] || [ "$REG_CODE" = "429" ]; }; then
        # Server with IPv6 only: the key refusal or the ban comes here.
        echo "Refused: $(conf_reason)"
        if conf_key_refused && conf_new_key; then
            continue
        fi
        conf_abort ""
        return 1
    elif [ "$REG_CODE" = "200" ]; then
        ok6=1
        echo "IPv6: $REG_BODY"
    elif [ "$REG_CODE" = "000" ]; then
        echo "IPv6: no IPv6 connection to $SPFBL_SERVER."
    else
        msg6=$(conf_reason 6 AAAA IPv6)
        echo "IPv6: refused: $msg6"
    fi
    break
    done
    # Protocol of the queries: both, or only the accepted one.
    if [ -n "$ok4" ] && [ -n "$ok6" ]; then
        CONF_IP_VERSION=""
    elif [ -n "$ok4" ]; then
        CONF_IP_VERSION="4"
        [ -n "$msg6" ] && echo "The SPFBL queries will use only IPv4."
    elif [ -n "$ok6" ]; then
        CONF_IP_VERSION="6"
        [ -n "$msg4" ] && echo "The SPFBL queries will use only IPv6."
    elif [ "$code4" = "000" ] && [ "$REG_CODE" = "000" ]; then
        # No answer by either protocol: not a hostname problem.
        spfbl_unavailable
        return 1
    else
        echo "SPFBL Irondome needs a valid FQDN on this server: the SPFBL sends to it"
        echo "the release signals of held messages. Set the hostname of this server"
        echo "with an A/AAAA record pointing to its IP."
        conf_abort ""
        return 1
    fi
    local group
    group=$(conf_group)
    conf_write "$group"
    if [ -n "$group" ]; then
        echo "Configuration written to $SPFBL_CONF (root:$group, 0640)."
    else
        echo "Configuration written to $SPFBL_CONF (root:root, 0640)."
        echo "Warning: no Exim process found to set the group allowed to read it."
        echo "Run again with SPFBL_GROUP=<group of the MTA user>, or spfbl.sh will query by IP."
    fi
}

function is_installed() {
    if [ "$PANEL" = "cpanel" ]; then
        [ -f /usr/local/cpanel/etc/exim/acls/ACL_RECIPIENT_BLOCK/spfbl_end_recipient ]
    elif [ "$PANEL" = "exim" ]; then
        [ -f "$EXIM_SPFBL_DIR/acl_check_rcpt.conf" ]
    elif [ "$PANEL" = "gateway" ]; then
        gw_installed
    else
        [ -f /etc/exim.acl_check_recipient.pre.conf ]
    fi
}

function install() {
    # The FQDN comes before everything: no package, no question and no change
    # in the host makes sense without it.
    conf_hostname_check || exit 1
    detect_distro
    [ "$PANEL" = "exim" ] && exim_check
    [ "$PANEL" = "gateway" ] && gw_check
    install_dependencies
    [ "$PANEL" = "gateway" ] && gw_user
    # SPFBL access key: the FQDN was already checked at the start.
    config
    spamcenter_prepare
    install_client
    client_check
    if [ "$PANEL" = "cpanel" ]; then
        cpanel_install_clamav
        install_sigs
        cpanel_configure_exim
    elif [ "$PANEL" = "exim" ]; then
        exim_install_clamav
        install_sigs
        exim_configure
    elif [ "$PANEL" = "gateway" ]; then
        gw_install_clamav
        install_sigs
        gw_build
        gw_configure
        gw_apply
    else
        da_install_clamav
        install_sigs
        da_configure_exim
    fi
    install_holding
    install_version_check
    conf_fix_group
    # 2.14: the antivirus must really scan (cPanel: clamdscan is not in the PATH).
    case "$PANEL" in
        cpanel) ;;
        exim) av_selftest Debian-exim ;;
        gateway) av_selftest "$GW_USER" ;;
        *) av_selftest mail ;;
    esac
    echo "SPFBL Irondome was successfully installed!"
    [ "$PANEL" = "gateway" ] && gw_notes
    echo ""
    echo "Installing SPFBL Firewall solution..."
    firewall
}

function prepare() {
    # Gateway only: everything but the switch. Port 25 stays with Postfix.
    [ "$PANEL" = "gateway" ] || fail "\"prepare\" is only for the SPFBL gateway (CyberPanel, aaPanel, iRedMail, CWP and Stalwart). Use \"install\"."
    conf_hostname_check || exit 1
    detect_distro
    gw_check
    install_dependencies
    gw_user
    # SPFBL access key: the FQDN was already checked at the start.
    config
    spamcenter_prepare
    install_client
    client_check
    gw_install_clamav
    install_sigs
    gw_build
    gw_configure
    conf_fix_group
    gw_ports
    gw_test
    echo ""
    if gw_switched; then
        echo "The gateway is already on port 25."
    else
        echo "SPFBL Irondome gateway prepared. Port 25 is still with $(gw_backend_name)."
        echo "To switch port 25 to the gateway: $0 switch"
    fi
}

function switch() {
    # Gateway only: Exim takes port 25.
    [ "$PANEL" = "gateway" ] || fail "\"switch\" is only for the SPFBL gateway."
    gw_installed || fail "The SPFBL gateway is not prepared yet. Run: $0 prepare"
    detect_distro
    gw_check
    gw_ports
    gw_test
    gw_switch
    install_holding
    install_version_check
    echo "SPFBL Irondome gateway is on port 25!"
    gw_notes
    echo ""
    echo "Installing SPFBL Firewall solution..."
    firewall
}

function rollback() {
    [ "$PANEL" = "gateway" ] || fail "\"rollback\" is only for the SPFBL gateway."
    gw_rollback
}

function update() {
    if ! is_installed; then
        echo "The SPFBL Irondome was not installed yet."
        exit 1
    fi
    detect_distro
    [ "$PANEL" = "exim" ] && exim_check
    [ "$PANEL" = "gateway" ] && gw_check
    install_dependencies
    # SPFBL access key: the one of spfbl.conf; without it, asked for on a
    # terminal. Any failure here only keeps the queries by IP.
    if [ -r "$SPFBL_CONF" ] && conf_key_valid "$(conf_value SPFBL_KEY)"; then
        echo "Using the SPFBL access key of $SPFBL_CONF."
    else
        CONF_SOFT=1 config || true
    fi
    spamcenter_prepare
    install_client
    # Signatures: script, master.conf and the SPFBL databases (spfbl.ldb included).
    install_sigs
    if [ "$PANEL" = "cpanel" ]; then
        cpanel_configure_exim
    elif [ "$PANEL" = "exim" ]; then
        exim_configure
    elif [ "$PANEL" = "gateway" ]; then
        gw_build
        gw_configure
        if gw_switched; then
            gw_apply
        else
            # Prepared or rolled back: port 25 stays with Postfix.
            gw_ports
            gw_test
            echo "Port 25 stays with $(gw_backend_name). To switch it to the gateway: $0 switch"
        fi
    else
        da_configure_exim
    fi
    install_holding
    install_version_check
    conf_fix_group
    firewall
}

function uninstall_notify() {
    # Declares the uninstallation to SPFBL (POST /client/uninstall/) with the
    # access key and the hostname, before anything is removed: the account
    # gets the uninstallation alert, not the one of a server that stopped
    # querying. Without a key (legacy, by IP) there is nothing to declare.
    # A failure only prints a note: the uninstallation goes on.
    local key hostname first version out code body
    key=$(conf_value SPFBL_KEY)
    conf_key_valid "$key" || return 0
    hostname=$(tr 'A-Z' 'a-z' < /proc/sys/kernel/hostname 2> /dev/null)
    [ -n "$hostname" ] || hostname=$(hostname 2> /dev/null | tr 'A-Z' 'a-z')
    first=$(conf_value IP_VERSION)
    for version in $(printf '%s\n' "$first" 4 6 | awk 'NF && !seen[$0]++'); do
        out=$(curl -"$version" -s --connect-timeout 10 -m 30 -X POST -w '\n%{http_code}' -K /dev/fd/3 \
            "$SPFBL_SERVER/client/uninstall/" 2> /dev/null \
            3<<< "header = \"Authorization: Bearer $key\""$'\n'"header = \"X-SPFBL-Hostname: $hostname\"")
        code=${out##*$'\n'}
        body=${out%$'\n'*}
        body=${body%%$'\n'*}
        case "$code" in
            200)
                echo "SPFBL notified: $hostname left the MTA clients of the account."
                return 0 ;;
            404)
                echo "SPFBL notified: $hostname was not among the MTA clients of the account."
                return 0 ;;
        esac
    done
    echo "SPFBL could not be notified of the uninstallation (HTTP ${code:-000})."
    echo "The account gets the notice of a server that stopped querying instead."
}

function uninstall() {
    uninstall_notify
    remove_additional_dbs
    if [ "$PANEL" = "cpanel" ]; then
        cpanel_uninstall
    elif [ "$PANEL" = "exim" ]; then
        exim_uninstall
    elif [ "$PANEL" = "gateway" ]; then
        gw_uninstall
    else
        da_uninstall
    fi
    uninstall_common
    # 2.17: the Roundcube integration does not depend on the Irondome.
    if rc_installed; then
        echo "The Roundcube Spam button integration was kept. To remove it: $0 roundcube-remove"
    fi
    echo ""
    echo "SPFBL Irondome was uninstalled."
    # 2.22: the access key stays on the host on purpose, because the other
    # SPFBL services read it. An operator who is done with SPFBL has to be
    # told, or the key is left behind on a server that is given away.
    if [ -f "$SPFBL_CONF" ]; then
        echo ""
        echo "The SPFBL client ($SPFBL_CLIENT) and $SPFBL_CONF were kept:"
        echo "the access key in that file is also used by the other SPFBL services of"
        echo "this server, such as the Roundcube Spam button and the firewall."
        echo "If this server is not going to use SPFBL any more, remove $SPFBL_CONF"
        echo "and revoke the key in the SPFBL panel (Access keys)."
    fi
}

###########################################################################
# Roundcube: the Spam button sends the message to the SPFBL samples
###########################################################################
#
# 2.17 (09/12/2026). Independent from the Irondome: also for servers that
# only use the logical vaccines. The markasjunk plugin of Roundcube 1.5 or
# newer, with its cmd_learn driver, runs a command for each message marked
# as spam, with the message in a temporary file (%f) that Roundcube deletes
# as soon as the command returns.
#
# Security design:
#  - The SPFBL access key is the one of /etc/spfbl/spfbl.conf (the same key
#    of the server, as the MTA uses) and is never readable by the web
#    server: any PHP site under the same user could read it.
#  - The web server user only runs $RC_WRAPPER, which copies the message
#    into $RC_SPOOL (root:<web group>, 1730: the web group creates files
#    there, but cannot list or read the queue, nor remove files of others).
#  - Every minute, root ($RC_SENDER, from cron) moves each message into a
#    root-only folder before looking at it, so the web user cannot swap it
#    for a link to a file of the system, refuses links and hard links, and
#    sends it with the key through a file descriptor, never on the command
#    line. A message already sent (same SHA-256) is not sent again.
#  - No local limit: each sample is billed to the account that owns the key.
#  - Messages waiting because of BUSY, UNAVAILABLE, DISK, BILLING or a
#    network failure are tried again every minute for up to 3 days. A
#    message the server already has (DUPLICATE) and one it refuses for good
#    (EMPTY, TOO_LARGE, MSG, NOT_EML, NOT_SUPPORTED) leave the queue at
#    once: waiting for those would stop every sample behind them.
#
# Supported for now: Roundcube from the distribution packages (Debian,
# Ubuntu, EPEL), iRedMail and manual installations, without SELinux
# enforcing. Panels that rewrite Roundcube on their updates (Plesk,
# DirectAdmin, HestiaCP and others) are refused with a request to contact
# the SPFBL team, which implements each new case.
#
# 2.18 (10/12/2026). Roundcube of cPanel (checked on cPanel 11.134 with
# Roundcube 1.7.7 on Ubuntu 22.04):
#  - No file of the cPanel packages is changed. cPanel regenerates
#    config/config.inc.php and owns plugins/markasjunk/config.inc.php, but
#    its config.inc.php includes every config/inc.d/*.php at the end. This
#    integration adds its own config/inc.d/999-spfbl-samples.inc.php, which
#    sets markasjunk_spam_cmd as an immutable value of rcube_config, so the
#    plugin configuration loaded later does not replace it.
#  - The SpamAssassin learning of cPanel is kept: the command runs the
#    queue wrapper and then the spam command of the plugin configuration of
#    cPanel (sa-learn), read on each load, so a new command of cPanel is
#    followed without a new installation.
#  - The webmail runs as the system user of each cPanel account: the queue
#    is root:root 1733 (any account drops a message there, none lists,
#    reads or removes the others), and root sends each message as before.
#  - Each cPanel account (owner of the queued file) sends at most
#    SPFBL_RC_LIMIT samples a day (default 50, written in
#    /var/lib/spfbl-samples/limit; 0 means no limit): the samples are billed
#    to the account of the server owner, not to who presses the button.
#  - The sender puts the inc.d file back within a minute if a cPanel update
#    ever removes or changes it.
#  - The key check and the sender follow IP_VERSION of spfbl.conf, as the
#    SPFBL client: before, a host with a broken IPv6 (IP_VERSION=4) got
#    "SPFBL did not answer" in the installation.
#  - The key check uses POST /samples/ (action=list): the GET of 2.17 got
#    the "Forbidden" of the server and was read as "SPFBL did not answer".

RC_WRAPPER="/usr/local/bin/spfbl-roundcube-spam"
RC_SENDER="/usr/local/sbin/spfbl-samples-send"
RC_CRON="/etc/cron.d/spfbl-samples"
RC_SPOOL="/var/spool/spfbl-samples"
# 2.24: driver of this integration for the markasjunk plugin, used when PHP
# refuses shell_exec for the webmail (HestiaCP hardens PHP that way). It
# queues the message from PHP itself, without any system command.
RC_DRIVER_NAME="spfbl_queue"
RC_OWN_DRIVER=""
RC_STATE="/var/lib/spfbl-samples"
# Files changed or created by this integration, for the removal.
RC_RECORD="$SPFBL_CONF_DIR/roundcube.list"
RC_BEGIN="// BEGIN SPFBL samples (spfbl.irondome.sh)"
RC_END="// END SPFBL samples"

RC_DIR=""
RC_VERSION=""
RC_MAIN=""
RC_PLUGIN_CONF=""
RC_GROUP=""
# 2.23: PHP-FPM pool that serves this Roundcube, and the user it runs as.
RC_POOL_CONF=""
RC_POOL_USER=""
# 2.18: "cpanel" for the Roundcube of cPanel, empty otherwise.
RC_MODE=""
RC_INCD=""
# Daily samples per account in the cPanel mode (0: no limit).
RC_LIMIT_DEFAULT=50

function rc_installed() {
    [ -f "$RC_RECORD" ]
}

function rc_version_of() {
    # RCMAIL_VERSION of an installation, e.g. "1.6.9".
    sed -n "s/.*define('RCMAIL_VERSION', *'\([^']*\)'.*/\1/p" "$1/program/include/iniset.php" 2> /dev/null | head -1
}

function rc_find() {
    # Roundcube installations on this host: the usual folders and a search
    # for program/include/iniset.php, one line per real folder.
    local dir
    {
        for dir in /usr/share/roundcube /usr/share/roundcubemail /var/lib/roundcube \
                   /opt/www/roundcubemail /usr/share/psa-roundcube \
                   /usr/local/cpanel/base/3rdparty/roundcube \
                   /var/www/html/roundcube /var/www/roundcube /var/www/roundcubemail \
                   /var/www/html/roundcubemail /srv/roundcube /usr/local/www/roundcube; do
            [ -f "$dir/program/include/iniset.php" ] && readlink -f "$dir"
        done
        find /var/www /srv /opt /usr/share /usr/local /home -maxdepth 5 \
             -path '*/program/include/iniset.php' 2> /dev/null |
            while IFS= read -r dir; do
                grep -q RCMAIL_VERSION "$dir" 2> /dev/null && readlink -f "${dir%/program/include/iniset.php}"
            done
    } | awk 'NF && !seen[$0]++'
}

function rc_unsupported() {
    # Not supported yet: what was found, and the request to the SPFBL team.
    echo ""
    echo "The Roundcube integration does not support this case yet: $1."
    echo "Our team implements it for new cases. Please write to $CONTACT_EMAIL"
    echo "asking for the Roundcube integration, and include these lines:"
    detect_os_name
    detect_any_panel
    echo "  Linux: $OS_NAME"
    echo "  Control panel: ${PANEL_FOUND:-none}${PANEL_VERSION:+ $PANEL_VERSION}"
    echo "  Roundcube: ${RC_DIR:-not found}${RC_VERSION:+ ($RC_VERSION)}"
    if command -v getenforce > /dev/null 2>&1; then
        echo "  SELinux: $(getenforce 2> /dev/null)"
    fi
    exit 1
}

function rc_vulnerable_cmd_learn() {
    # CVE-2026-74997 (CVSS 8.8, alta): o driver cmd_learn da markasjunk monta
    # comandos do sistema com valores de substituicao tirados da mensagem, de
    # modo que um usuario autenticado do webmail executa comandos no servidor.
    # Corrigido no Roundcube 1.6.18 e 1.7.3. Esta integracao e justamente quem
    # liga a markasjunk e escolhe o cmd_learn, entao ela nao pode fazer isso
    # numa versao em que esse driver e vulneravel.
    local v="${1:-$RC_VERSION}" branch
    [ -n "$v" ] || return 1
    branch=$(echo "$v" | cut -d. -f1,2)
    case "$branch" in
        1.7)
            [ "$(printf '%s\n%s\n' "$v" 1.7.3 | sort -V | head -1)" = "$v" ] && [ "$v" != "1.7.3" ] ;;
        *)
            [ "$(printf '%s\n%s\n' "$v" 1.6.18 | sort -V | head -1)" = "$v" ] && [ "$v" != "1.6.18" ] ;;
    esac
}

function rc_pool_conf() {
    # PHP-FPM pool configuration that serves this Roundcube: the one that
    # names the Roundcube folder in any of its paths (chdir, open_basedir, a
    # session path). Prints the file; nothing when there is no such pool,
    # which is the case of a webmail served by mod_php.
    local file
    for file in /etc/php/*/fpm/pool.d/*.conf /etc/php*/fpm/pool.d/*.conf \
                /etc/php-fpm.d/*.conf /etc/opt/remi/php*/php-fpm.d/*.conf \
                /usr/local/etc/php-fpm.d/*.conf; do
        [ -f "$file" ] || continue
        grep -qF "$RC_DIR" "$file" 2> /dev/null && { echo "$file"; return 0; }
    done
    return 1
}

function rc_pool_value() {
    # Value of a directive of a pool configuration, in the three forms
    # PHP-FPM accepts: "name = value", php_admin_value[name] and
    # php_value[name]. The last assignment wins, as in the file itself.
    local file="$1" name="$2"
    [ -f "$file" ] || return 0
    sed -n -E "s/^[[:space:]]*(php_admin_value\[$name\]|php_value\[$name\]|$name)[[:space:]]*=[[:space:]]*(.*)$/\2/p" "$file" |
        sed -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/' | tail -1
}

function rc_shell_exec_disabled() {
    # True when PHP refuses shell_exec for this webmail. The markasjunk
    # driver cmd_learn runs the queue command with shell_exec, so with it
    # disabled the Spam button ends in a PHP fatal error before the message
    # even moves to the Spam folder (27/12, on a HestiaCP host whose PHP 8.5
    # has shell_exec in disable_functions: the installation said it had
    # succeeded and the button never worked). The pool configuration wins
    # over the php.ini of the FPM, which wins over the command line PHP.
    local value="" ini
    if [ -n "$RC_POOL_CONF" ]; then
        value=$(rc_pool_value "$RC_POOL_CONF" disable_functions)
        if [ -z "$value" ]; then
            ini="${RC_POOL_CONF%/pool.d/*}/php.ini"
            [ -f "$ini" ] && value=$(sed -n -E 's/^[[:space:]]*disable_functions[[:space:]]*=[[:space:]]*(.*)$/\1/p' "$ini" | tail -1)
        fi
    fi
    if [ -z "$value" ] && command -v php > /dev/null 2>&1; then
        value=$(php -r 'echo ini_get("disable_functions");' 2> /dev/null)
    fi
    [[ ",${value// /}," == *",shell_exec,"* ]]
}

function rc_open_basedir() {
    # 2.25: the open_basedir PHP applies to this webmail, or nothing. The
    # pool configuration wins over the php.ini of the FPM. Inside that fence
    # is_dir() and fopen() answer false for a path outside it, whatever the
    # permissions of the folder are.
    local value="" ini
    if [ -n "$RC_POOL_CONF" ]; then
        value=$(rc_pool_value "$RC_POOL_CONF" open_basedir)
        if [ -z "$value" ]; then
            ini="${RC_POOL_CONF%/pool.d/*}/php.ini"
            [ -f "$ini" ] && value=$(sed -n -E 's/^[[:space:]]*open_basedir[[:space:]]*=[[:space:]]*(.*)$/\1/p' "$ini" |
                sed -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/' | tail -1)
        fi
    fi
    [ "$value" = "none" ] && value=""
    printf '%s' "$value"
}

function rc_open_basedir_allows() {
    # 2.25: true when the path is inside the open_basedir value (or there is
    # none). PHP compares by prefix: an entry without the final slash also
    # allows every path that begins with it.
    local value="$1" path="$2" entry
    [ -n "$value" ] || return 0
    local IFS=':'
    for entry in $value; do
        [ -n "$entry" ] || continue
        case "$path/" in
            "$entry"*) return 0 ;;
        esac
    done
    return 1
}

function rc_check_queue_access() {
    # The webmail user must be able to create a file in the queue. Without
    # this check, a wrong group gives an installation that reports success
    # and a Spam button that queues nothing, in silence (27/12). The check
    # is done as the user itself, not by reading permissions.
    local user="$1" probe
    [ -n "$user" ] || return 0
    id "$user" > /dev/null 2>&1 || return 0
    command -v runuser > /dev/null 2>&1 || return 0
    probe=".in.spfbl-check.$$"
    if runuser -u "$user" -- sh -c "umask 077; : > '$RC_SPOOL/$probe'" 2> /dev/null; then
        rm -f "$RC_SPOOL/$probe"
        # 2.25: with the driver of this integration it is PHP that writes,
        # inside its open_basedir. The same test is repeated by PHP with
        # that fence, because the shell above does not see it (28/12: on a
        # customer server the permissions were right and PHP queued nothing,
        # in silence, until the pool was changed).
        local php basedir
        php=$(rc_php)
        basedir=$(rc_open_basedir)
        if [ -n "$RC_OWN_DRIVER" ] && [ -n "$php" ] && [ -n "$basedir" ]; then
            if ! runuser -u "$user" -- "$php" -d "open_basedir=$basedir" -r '
                    $s = $argv[1]; $t = $s . "/" . $argv[2];
                    if (!is_dir($s) || !is_writable($s)) { exit(1); }
                    $o = umask(0077); $f = @fopen($t, "x"); umask($o);
                    if (!$f) { exit(1); }
                    fclose($f); @unlink($t); exit(0);' "$RC_SPOOL" "$probe" > /dev/null 2>&1; then
                rm -f "$RC_SPOOL/$probe"
                echo ""
                echo "WARNING: PHP cannot write in $RC_SPOOL inside its open_basedir"
                echo "($basedir), so the Spam button would queue nothing."
                return 1
            fi
            rm -f "$RC_SPOOL/$probe"
            echo "Queue access checked: $user can queue messages in $RC_SPOOL, also from PHP inside its open_basedir."
            return 0
        fi
        echo "Queue access checked: $user can queue messages in $RC_SPOOL."
        return 0
    fi
    rm -f "$RC_SPOOL/$probe"
    echo ""
    echo "WARNING: the webmail user $user cannot create files in $RC_SPOOL,"
    echo "so the Spam button would queue nothing. The queue is root:$RC_GROUP (1730)."
    echo "Run again with SPFBL_RC_GROUP=<group of the webmail user>."
    return 1
}

function rc_select() {
    # Chooses the installation (asks when there is more than one) and checks
    # everything before any change.
    local found count choice
    found=$(rc_find)
    count=$(printf '%s\n' "$found" | awk 'NF' | wc -l)
    if [ "$count" -eq 0 ]; then
        rc_unsupported "no Roundcube was found on this host (Roundcube inside Docker is not supported)"
    elif [ "$count" -eq 1 ]; then
        RC_DIR="$found"
    else
        echo "Roundcube installations found:"
        local i=0 dir
        while IFS= read -r dir; do
            i=$((i + 1))
            echo "  $i) $dir ($(rc_version_of "$dir"))"
        done <<< "$found"
        (exec < /dev/tty) 2> /dev/null || fail "More than one Roundcube and no terminal to choose one."
        while true; do
            read -r -p "Choose the Roundcube installation: " choice < /dev/tty || exit 1
            if [[ $choice =~ ^[0-9]+$ ]] && [ "$choice" -ge 1 ] && [ "$choice" -le "$count" ]; then
                RC_DIR=$(printf '%s\n' "$found" | sed -n "${choice}p")
                break
            fi
            echo "Invalid option."
        done
    fi
    RC_VERSION=$(rc_version_of "$RC_DIR")
    echo "Roundcube found: $RC_DIR (${RC_VERSION:-unknown version})"
    # Panels rewrite their Roundcube on updates: each one needs its own way.
    detect_any_panel
    case "$RC_DIR" in
        # 2.18: own configuration file in config/inc.d (rc_select_cpanel).
        /usr/local/cpanel/*) RC_MODE="cpanel" ;;
        */psa-roundcube*) rc_unsupported "Roundcube of Plesk" ;;
    esac
    if [ "$RC_MODE" != "cpanel" ]; then
        case "$PANEL_FOUND" in
            ""|iRedMail) ;;
            # 2.22: v-add-sys-roundcube overwrites config.inc.php with the
            # template of HestiaCP, and upgrade.sh runs it whenever it upgrades
            # Roundcube. The plugin block is put back by the sender, and the
            # plugin configuration goes to the configuration folder, which that
            # script never touches.
            HestiaCP) RC_MODE="hestia" ;;
            *) rc_unsupported "Roundcube on a server with $PANEL_FOUND" ;;
        esac
    fi
    # markasjunk with drivers is part of Roundcube since 1.5.
    local major minor
    major=$(echo "$RC_VERSION" | cut -d. -f1)
    minor=$(echo "$RC_VERSION" | cut -d. -f2 | tr -cd '0-9')
    if ! [[ $major =~ ^[0-9]+$ ]] || [ "$major" -lt 1 ] || { [ "$major" -eq 1 ] && [ "${minor:-0}" -lt 5 ]; }; then
        rc_unsupported "Roundcube ${RC_VERSION:-of unknown version}, older than 1.5"
    fi
    if ! grep -q "'%f'" "$RC_DIR/plugins/markasjunk/drivers/cmd_learn.php" 2> /dev/null; then
        rc_unsupported "the markasjunk plugin of this Roundcube has no cmd_learn driver with %f"
    fi
    # 2.23: CVE-2026-74997. Checked before anything is configured.
    if rc_vulnerable_cmd_learn; then
        echo ""
        echo "Roundcube $RC_VERSION is affected by CVE-2026-74997 (CVSS 8.8, high): the"
        echo "markasjunk driver cmd_learn builds system commands with replacement values"
        echo "taken from the message, so a user of this webmail can run commands on this"
        echo "server. This integration is what turns markasjunk and cmd_learn on, so it"
        echo "does not do that here."
        echo "Update Roundcube to 1.6.18 or 1.7.3 (or newer) and run this again."
        rc_unsupported "Roundcube $RC_VERSION with the cmd_learn vulnerability (CVE-2026-74997)"
    fi
    if command -v getenforce > /dev/null 2>&1 && [ "$(getenforce 2> /dev/null)" = "Enforcing" ]; then
        rc_unsupported "SELinux enforcing"
    fi
    [ -d /etc/cron.d ] || rc_unsupported "no /etc/cron.d on this host"
    if [ "$RC_MODE" = "cpanel" ]; then
        rc_select_cpanel
        return 0
    fi
    RC_MAIN=$(readlink -f "$RC_DIR/config/config.inc.php")
    [ -f "$RC_MAIN" ] || rc_unsupported "no config/config.inc.php in $RC_DIR"
    # The plugin configuration that Roundcube loads: the file of the plugin
    # folder or, without it, markasjunk.inc.php beside the main one.
    if [ "$RC_MODE" = "hestia" ] && [ ! -e "$RC_DIR/plugins/markasjunk/config.inc.php" ]; then
        # rcube_plugin::load_config falls back to <plugin>.inc.php in the
        # configuration folder. On HestiaCP the Roundcube folder is replaced
        # whole on an upgrade, so the plugin folder is not a place to write.
        RC_PLUGIN_CONF="$(dirname "$RC_MAIN")/markasjunk.inc.php"
    elif [ -e "$RC_DIR/plugins/markasjunk/config.inc.php" ]; then
        RC_PLUGIN_CONF=$(readlink -f "$RC_DIR/plugins/markasjunk/config.inc.php")
    elif [ -f "$(dirname "$RC_MAIN")/markasjunk.inc.php" ]; then
        RC_PLUGIN_CONF="$(dirname "$RC_MAIN")/markasjunk.inc.php"
    else
        RC_PLUGIN_CONF="$RC_DIR/plugins/markasjunk/config.inc.php"
    fi
    # Spam learning already configured by the administrator: never replaced.
    local file
    for file in "$RC_MAIN" "$RC_PLUGIN_CONF"; do
        [ -f "$file" ] || continue
        if rc_strip "$file" | grep -E "^[[:space:]]*\\\$config\[['\"]markasjunk_(learning_driver|spam_cmd)['\"]\][[:space:]]*=" |
           grep -vqE "=[[:space:]]*(null|''|\"\"|false)[[:space:]]*;"; then
            rc_unsupported "markasjunk already has a learning driver or a spam command in $file"
        fi
    done
    # The user and the group that run PHP for this webmail. 2.23 (27/12):
    # the group used to come from the Roundcube temporary folder, which is
    # the group of whoever created that folder and not of who runs PHP. On
    # HestiaCP that folder is www-data while the webmail pool runs as
    # hestiamail, so the queue was created without write access for the
    # webmail and the Spam button queued nothing, in silence. The pool that
    # serves this Roundcube is the right source; the folder stays as the
    # fallback, for a webmail served by mod_php.
    local pool_group="" origin temp
    RC_POOL_CONF=$(rc_pool_conf)
    RC_POOL_USER=""
    if [ -n "$RC_POOL_CONF" ]; then
        RC_POOL_USER=$(rc_pool_value "$RC_POOL_CONF" user)
        pool_group=$(rc_pool_value "$RC_POOL_CONF" group)
        [ -n "$pool_group" ] || pool_group=$(id -gn "$RC_POOL_USER" 2> /dev/null)
        getent group "$pool_group" > /dev/null 2>&1 || pool_group=""
    fi
    temp=$(rc_strip "$RC_MAIN" | sed -n "s/^[[:space:]]*\$config\[['\"]temp_dir['\"]\][[:space:]]*=[[:space:]]*['\"]\([^'\"]*\)['\"].*/\1/p" | tail -1)
    [ -n "$temp" ] && [ "${temp#/}" != "$temp" ] || temp="$RC_DIR/temp"
    temp=$(readlink -f "$temp")
    if [ -n "$SPFBL_RC_GROUP" ]; then
        getent group "$SPFBL_RC_GROUP" > /dev/null || fail "The group $SPFBL_RC_GROUP does not exist."
        RC_GROUP="$SPFBL_RC_GROUP"
        origin="SPFBL_RC_GROUP"
    elif [ -n "$pool_group" ] && [ "$pool_group" != "root" ]; then
        RC_GROUP="$pool_group"
        origin="the PHP-FPM pool $RC_POOL_CONF"
    else
        RC_GROUP=$(stat -c %G "$temp" 2> /dev/null)
        [ "$RC_GROUP" = "root" ] && RC_GROUP=""
        [ -n "$RC_GROUP" ] || fail "Could not find the web server group from $temp. Run again with SPFBL_RC_GROUP=<group of the web server user>."
        origin="$temp"
    fi
    echo "Web server group (from $origin): $RC_GROUP"
    [ -n "$RC_POOL_USER" ] && echo "Webmail PHP user: $RC_POOL_USER"
    # 2.23: PHP without shell_exec cannot run the markasjunk driver that
    # this integration configures. Refusing here is the whole point: before,
    # the installation reported success and the button was dead.
    # 2.24: instead of refusing (2.23 left such a host without the button),
    # the integration uses its own markasjunk driver, which queues the
    # message from PHP and needs no shell_exec. The driver follows the
    # interface that markasjunk.php of this Roundcube calls; without that
    # interface the refusal stays, because a wrong driver is a dead button.
    if rc_shell_exec_disabled; then
        echo ""
        echo "PHP refuses shell_exec for this webmail: it is listed in disable_functions${RC_POOL_CONF:+ of $RC_POOL_CONF}."
        if grep -q 'markasjunk_{\$driver_name}' "$RC_DIR/plugins/markasjunk/markasjunk.php" 2> /dev/null &&
           grep -q -- '->spam(\$uids, \$source_mbox, \$dest_mbox)' "$RC_DIR/plugins/markasjunk/markasjunk.php" 2> /dev/null; then
            RC_OWN_DRIVER="1"
            echo "The markasjunk driver cmd_learn needs shell_exec, so this integration"
            echo "installs its own driver ($RC_DRIVER_NAME), which queues the message from PHP."
            # 2.25: that driver writes from PHP, so the queue must be inside
            # the open_basedir of the webmail. Checked before any change: a
            # queue outside it is a button that queues nothing, in silence.
            local rc_basedir
            rc_basedir=$(rc_open_basedir)
            if ! rc_open_basedir_allows "$rc_basedir" "$RC_SPOOL"; then
                echo ""
                echo "PHP of this webmail is limited by open_basedir, and the queue is outside it:"
                echo "   $rc_basedir"
                echo "Add the queue to that value, reload PHP-FPM and run this command again:"
                echo "   php_admin_value[open_basedir] = $rc_basedir:$RC_SPOOL"
                [ -n "$RC_POOL_CONF" ] && echo "The value comes from $RC_POOL_CONF or from the php.ini of that PHP-FPM."
                echo "If the panel builds that file from a template, change the template too,"
                echo "or the next rebuild removes the line. Nothing was changed on this host."
                rc_unsupported "queue outside the open_basedir of the webmail PHP"
            fi
        else
            echo "The markasjunk driver cmd_learn runs the queue command with shell_exec, and"
            echo "the markasjunk plugin of this Roundcube does not call drivers the way the"
            echo "driver of this integration expects. Nothing was changed on this host."
            rc_unsupported "PHP with shell_exec disabled for the webmail"
        fi
    fi
}

function rc_driver_content() {
    # 2.24: the markasjunk driver of this integration. Same job of the
    # wrapper spfbl-roundcube-spam, done by PHP: a copy of the message goes
    # to the queue as .in.<name> and is renamed to <name>.eml when complete;
    # root sends it within a minute. No system command, no value of the
    # message in any command. The access key is never read here.
    cat << 'PHPEOF'
<?php

/**
 * SPFBL samples queue driver for the MarkASJunk plugin of Roundcube.
 * Installed by spfbl.irondome.sh (Roundcube integration) on hosts where PHP
 * refuses shell_exec. Remove with: spfbl.irondome.sh roundcube-remove
 */
class markasjunk_spfbl_queue
{
    public $is_error = false;

    public function spam($uids, $src_mbox, $dst_mbox)
    {
        $spool = '/var/spool/spfbl-samples';
        $limit = 16777216;

        if (!is_dir($spool) || !is_writable($spool)) {
            $this->_log("the queue {$spool} is missing, not writable or outside open_basedir: nothing queued");
            return;
        }

        // The sender of root leaves a mark in the queue every minute. An
        // old mark means samples are piling up and nothing is being sent.
        $alive = @filemtime("{$spool}/.alive/mark");
        if ($alive !== false && time() - $alive > 900) {
            $this->_log('the sender has not run for ' . (int) ((time() - $alive) / 60)
                . ' minutes: samples are queued but not sent (check the cron of spfbl-samples-send)');
        }

        $rcube = rcube::get_instance();
        $storage = $rcube->get_storage();

        if (is_string($src_mbox) && $src_mbox !== '') {
            $storage->set_folder($src_mbox);
        }

        foreach ((array) $uids as $uid) {
            try {
                $name = bin2hex(random_bytes(8));
            } catch (Exception $e) {
                $this->_log("no random name for the message {$uid}: not queued");
                continue;
            }

            $temp = "{$spool}/.in.{$name}";
            $old = umask(0077);
            $fp = @fopen($temp, 'x');
            umask($old);

            if (!$fp) {
                $this->_log("could not create a file in {$spool} for the message {$uid}: not queued");
                continue;
            }

            // A copy cut short (IMAP error, disk full) must never become a
            // sample: the fetch and the close are both checked.
            $fetched = $storage->get_raw_body($uid, $fp);
            $closed = fclose($fp);
            clearstatcache(true, $temp);
            $size = @filesize($temp);

            if ($fetched === false || !$closed || $size === false || $size <= 0) {
                @unlink($temp);
                $this->_log("the message {$uid} could not be copied from the mailbox: not queued");
            } elseif ($size > $limit) {
                @unlink($temp);
                $this->_log("the message {$uid} has {$size} bytes, above the limit of {$limit}: not queued");
            } elseif (!@rename($temp, "{$spool}/{$name}.eml")) {
                @unlink($temp);
                $this->_log("could not finish the file of the message {$uid} in {$spool}: not queued");
            }
        }
    }

    private function _log($text)
    {
        // Every reason for not queueing goes to the error log of Roundcube.
        // The move to the Spam folder is never stopped by it.
        rcube::raise_error([
            'code' => 600, 'file' => __FILE__, 'line' => __LINE__,
            'message' => "markasjunk spfbl_queue: {$text}",
        ], true, false);
    }

    public function ham($uids, $src_mbox, $dst_mbox)
    {
        // Nothing to do: only messages marked as spam become samples.
    }
}
PHPEOF
}

function rc_write_driver() {
    # 2.24: the driver file goes to the drivers folder of the plugin, which
    # is the only place markasjunk loads drivers from. An upgrade of
    # Roundcube may replace that folder, so the sender keeps a copy and puts
    # the file back within a minute (driver.php and driver.path).
    local target="$RC_DIR/plugins/markasjunk/drivers/$RC_DRIVER_NAME.php" php
    mkdir -p "$RC_STATE"
    rc_driver_content > "$RC_STATE/driver.php"
    printf '%s\n' "$target" > "$RC_STATE/driver.path"
    chmod 600 "$RC_STATE/driver.path"
    chmod 644 "$RC_STATE/driver.php"
    php=$(rc_php)
    if [ -n "$php" ] && ! "$php" -l "$RC_STATE/driver.php" > /dev/null 2>&1; then
        rm -f "$RC_STATE/driver.php" "$RC_STATE/driver.path"
        fail "The driver of this integration did not pass the PHP syntax check of this host. Nothing else was changed."
    fi
    cat "$RC_STATE/driver.php" > "$target.spfbl-tmp" && chmod 644 "$target.spfbl-tmp" && mv -f "$target.spfbl-tmp" "$target"
    grep -qxF "created $target" "$RC_RECORD" || echo "created $target" >> "$RC_RECORD"
    echo "Driver installed: $target"
}

function rc_select_cpanel() {
    # 2.18: checks of the Roundcube of cPanel. cPanel regenerates
    # config.inc.php, which includes config/inc.d/*.php at the end: that
    # folder is the only place changed here, with a file of this
    # integration that no cPanel package owns.
    RC_MAIN="$RC_DIR/config/config.inc.php"
    [ -f "$RC_MAIN" ] || rc_unsupported "no config/config.inc.php in the Roundcube of cPanel"
    [ -d "$RC_DIR/config/inc.d" ] || rc_unsupported "no config/inc.d in the Roundcube of cPanel"
    grep -q 'config/inc\.d/\*\.php' "$RC_MAIN" || \
        rc_unsupported "the config.inc.php of cPanel does not include config/inc.d/*.php"
    grep -q 'function set(\$name, \$value, \$immutable' "$RC_DIR/program/lib/Roundcube/rcube_config.php" 2> /dev/null || \
        rc_unsupported "this Roundcube has no immutable configuration values"
    RC_INCD="$RC_DIR/config/inc.d/999-spfbl-samples.inc.php"
    RC_PLUGIN_CONF="$RC_DIR/plugins/markasjunk/config.inc.php"
    echo "Roundcube of cPanel: the Spam button keeps the SpamAssassin learning of cPanel."
}

function rc_php() {
    # PHP for the syntax check: the one of the system or the one of cPanel.
    if command -v php > /dev/null 2>&1; then
        command -v php
    elif [ -x /usr/local/cpanel/3rdparty/bin/php ]; then
        echo /usr/local/cpanel/3rdparty/bin/php
    fi
}

function rc_incd_content() {
    # 2.18: the configuration file of the cPanel mode. It runs inside
    # rcube_config::load_from_file ($this), through the include of
    # config/inc.d by the config.inc.php of cPanel. The spam command is
    # immutable: the plugin configuration of cPanel, loaded later, does not
    # replace it. The spam command of cPanel (sa-learn) runs after the
    # queue wrapper, read from the plugin configuration on each load.
    cat << PHPEOF
<?php
$RC_BEGIN
// Roundcube Spam button to the SPFBL samples, keeping the SpamAssassin
// learning of cPanel. Remove with: spfbl.irondome.sh roundcube-remove
if (isset(\$this) && \$this instanceof rcube_config) {
    \$spfbl_original = null;
    \$spfbl_plugin = dirname(__DIR__, 2) . '/plugins/markasjunk/config.inc.php';
    if (is_readable(\$spfbl_plugin)) {
        \$spfbl_original = (function (\$file) {
            \$config = [];
            include \$file;
            return \$config['markasjunk_spam_cmd'] ?? null;
        })(\$spfbl_plugin);
    }
    \$spfbl_command = '$RC_WRAPPER %f';
    if (is_string(\$spfbl_original) && trim(\$spfbl_original) !== ''
            && strpos(\$spfbl_original, 'spfbl-roundcube-spam') === false) {
        \$spfbl_command .= '; ' . \$spfbl_original;
    }
    \$this->set('markasjunk_learning_driver', 'cmd_learn', true);
    \$this->set('markasjunk_spam_cmd', \$spfbl_command, true);
    unset(\$spfbl_original, \$spfbl_plugin, \$spfbl_command);
}
$RC_END
PHPEOF
}

function rc_strip() {
    # The file without the block of this integration.
    awk -v b="$RC_BEGIN" -v e="$RC_END" '$0 == b { skip = 1 } !skip { print } $0 == e { skip = 0 }' "$1"
}

function rc_lint() {
    # PHP syntax of a changed file; restores the backup when it breaks.
    local file="$1" backup="$2" php
    php=$(rc_php)
    [ -n "$php" ] || return 0
    if ! "$php" -l "$file" > /dev/null 2>&1; then
        if [ -n "$backup" ]; then
            cp -p "$backup" "$file"
        else
            rm -f "$file"
        fi
        fail "PHP refused the changed $file; it was restored."
    fi
}

function rc_add_block() {
    # Adds the block to a PHP file: before a final "?>" when there is one
    # (after it, the code would be printed instead of run), or at the end.
    # Creates the file when it does not exist. Keeps a backup.
    local file="$1" block="$2" backup="" temp
    if grep -qxF "$RC_BEGIN" "$file" 2> /dev/null; then
        echo "Already configured: $file"
        return 0
    fi
    temp=$(mktemp) || fail "Could not create a temporary file."
    if [ -f "$file" ]; then
        backup="$file.spfbl-$(date +%Y%m%d%H%M%S)"
        cp -p "$file" "$backup" || fail "Could not back up $file."
        awk -v block="$block" '
            { line[NR] = $0 }
            END {
                last = NR
                while (last > 0 && line[last] ~ /^[[:space:]]*$/) last--
                close_tag = (last > 0 && line[last] ~ /^[[:space:]]*\?>[[:space:]]*$/)
                for (i = 1; i <= NR; i++) {
                    if (close_tag && i == last) print block
                    print line[i]
                }
                if (!close_tag) print block
            }' "$file" > "$temp"
        cat "$temp" > "$file"
        echo "$file" >> "$RC_RECORD"
    else
        printf '<?php\n\n%s\n' "$block" > "$file"
        chown --reference="$RC_MAIN" "$file" 2> /dev/null
        chmod --reference="$RC_MAIN" "$file" 2> /dev/null
        echo "created $file" >> "$RC_RECORD"
    fi
    rm -f "$temp"
    rc_lint "$file" "$backup"
    echo "Configured: $file${backup:+ (backup: $backup)}"
}

function rc_check_key() {
    # The key against the samples API (list, not billed): fails on an
    # invalid or revoked key; warns when the account has no active billing.
    local out result ipv
    # 2.18: the IP version of spfbl.conf, as the other calls (a host with a
    # broken IPv6 has IP_VERSION=4 there).
    ipv=$(conf_value IP_VERSION)
    # 2.18: POST, as the samples API answers only to POST (a GET falls
    # into the final "Forbidden" of the server, read as "no answer").
    out=$(curl ${ipv:+-$ipv} -s --connect-timeout 10 -m 60 -X POST --data 'action=list' -K /dev/fd/3 "$SPFBL_SERVER/samples/" 2> /dev/null \
        3<<< "header = \"Authorization: Bearer $1\"")
    result=$(printf '%s' "$out" | grep -o '"result" *: *"[A-Z_]*"' | head -1 | sed 's/.*"\([A-Z_]*\)"$/\1/')
    if [ -z "$result" ]; then
        # Key refusals may come as plain text.
        case "$out" in
            *KEY_REVOKED*) result="KEY_REVOKED" ;;
            *INVALID_KEY*|*"KEY REQUIRED"*) result="INVALID_KEY" ;;
        esac
    fi
    case "$result" in
        OK)
            if ! printf '%s' "$out" | grep -q '"billing" *: *true'; then
                echo "WARNING: this SPFBL account has no active billing. Samples are refused until"
                echo "billing is active; messages marked as spam wait in the queue for up to 3 days."
            fi
            return 0 ;;
        INVALID_KEY)
            echo "SPFBL refused the access key (invalid)." ;;
        KEY_REVOKED)
            echo "The SPFBL access key was revoked or expired. Create a new one in the SPFBL panel." ;;
        "")
            echo "SPFBL did not answer. Check the connection with: $0 diagnose" ;;
        *)
            echo "Unexpected answer of SPFBL: $result." ;;
    esac
    return 1
}

function rc_key() {
    # The key of the server: spfbl.conf, SPFBL_KEY in the environment, or
    # asked for on the terminal and then written into spfbl.conf.
    command -v curl > /dev/null || fail "curl is required."
    CONF_KEY="$SPFBL_KEY"
    if [ -z "$CONF_KEY" ]; then
        CONF_KEY=$(conf_value SPFBL_KEY)
        if conf_key_valid "$CONF_KEY"; then
            echo "Using the SPFBL access key of $SPFBL_CONF."
            rc_check_key "$CONF_KEY" || fail "Fix the key with: $0 key"
            return 0
        fi
        CONF_KEY=""
        (exec < /dev/tty) 2> /dev/null || fail "No SPFBL access key and no terminal to ask for it. Run again with SPFBL_KEY=... in the environment."
        echo "Create an access key in the SPFBL panel (Access keys) for this server."
        read -rs -p "SPFBL access key: " CONF_KEY < /dev/tty
        echo ""
        [ -n "$CONF_KEY" ] || { echo "Nothing was changed."; exit 0; }
    fi
    conf_key_valid "$CONF_KEY" || fail "This is not a valid SPFBL access key (spfbl_..., 58 characters)."
    rc_check_key "$CONF_KEY" || fail "Nothing was changed."
    # Same file and permissions of "config": the MTA keeps reading it.
    conf_write "$(conf_group)"
    echo "SPFBL access key written in $SPFBL_CONF."
}

function rc_write_scripts() {
    mkdir -p "$(dirname "$RC_SENDER")"
    # Run by the web server user: only queues a copy of the message.
    cat > "$RC_WRAPPER" << 'EOF'
#!/bin/sh
# Installed by spfbl.irondome.sh (Roundcube integration). Run by the Roundcube
# Spam button (markasjunk, cmd_learn, %f) as the web server user: copies the
# message into the SPFBL samples queue. root sends it within a minute
# (spfbl-samples-send); the SPFBL access key is never read here.
SPOOL=/var/spool/spfbl-samples
[ -f "$1" ] && [ -r "$1" ] || exit 0
size=$(wc -c < "$1")
[ "$size" -gt 0 ] && [ "$size" -le 16777216 ] || exit 0
umask 077
temp=$(mktemp "$SPOOL/.in.XXXXXXXXXX") || exit 0
if cat "$1" > "$temp"; then
    mv -f "$temp" "$SPOOL/${temp##*/.in.}.eml"
else
    rm -f "$temp"
fi
exit 0
EOF
    chown root:root "$RC_WRAPPER"
    chmod 755 "$RC_WRAPPER"
    # Run by root from cron: sends the queue with the key of spfbl.conf.
    cat > "$RC_SENDER" << 'EOF'
#!/bin/bash
# Installed by spfbl.irondome.sh (Roundcube integration). Run by root every
# minute: sends the messages queued by the Roundcube Spam button to the
# SPFBL samples (POST /samples/upload/), with the access key of spfbl.conf.
SPOOL=/var/spool/spfbl-samples
WORK="$SPOOL/.work"
STATE=/var/lib/spfbl-samples
CONF=/etc/spfbl/spfbl.conf
SERVER="https://matrix.spfbl.net"
umask 077
mkdir -p "$STATE/sent"
exec 9> "$STATE/lock"
flock -n 9 || exit 0
log() { logger -t spfbl-samples "$*" 2> /dev/null; }
# The work folder is created by the installer, owned by root: any other
# owner means someone else created it, and nothing is sent.
if [ -L "$WORK" ] || [ ! -d "$WORK" ] || [ "$(stat -c %u "$WORK")" != "0" ]; then
    log "$WORK is not a folder of root: nothing sent (run spfbl.irondome.sh roundcube again)"
    exit 0
fi
key=$(awk 'index($0, "SPFBL_KEY=") == 1 { v = substr($0, 11); gsub(/^"|"$/, "", v); print v }' "$CONF" 2> /dev/null | tail -1)
# 2.18: the IP version of spfbl.conf (4 or 6), as the SPFBL client.
ipv=$(awk 'index($0, "IP_VERSION=") == 1 { v = substr($0, 12); gsub(/^"|"$/, "", v); print v }' "$CONF" 2> /dev/null | tail -1 | tr -cd '46')
# Sent hashes: 7 days. Copies never finished: 1 hour. Waiting: 3 days.
find "$STATE/sent" -type f -mtime +7 -delete 2> /dev/null
find "$SPOOL" -maxdepth 1 -name '.in.*' -mmin +60 -delete 2> /dev/null
# Anything else the web server user left there (never a message).
find "$SPOOL" -mindepth 1 -maxdepth 1 ! -name .work ! -name .alive ! -name '*.eml' ! -name '.in.*' -exec rm -rf {} + 2> /dev/null
# 2.25: mark of life for the webmail. The driver of this integration reads
# its date and writes in the log of Roundcube when the sender stopped.
# The webmail user can create names in the queue, so the mark lives in a
# folder of root: root never writes through a name that user could have
# planted (a link to another file). In a sticky folder, only root can
# replace a folder of root, so the check below cannot be raced.
if [ -L "$SPOOL/.alive" ] || [ ! -d "$SPOOL/.alive" ] || [ ! -O "$SPOOL/.alive" ]; then
    rm -rf "$SPOOL/.alive"
    mkdir -m 755 "$SPOOL/.alive" 2> /dev/null
fi
if [ ! -L "$SPOOL/.alive" ] && [ -d "$SPOOL/.alive" ] && [ -O "$SPOOL/.alive" ]; then
    : > "$SPOOL/.alive/mark"
fi
# 2.25: samples waiting for more than one hour mean the queue is not being
# emptied (no answer, credit, key). One log line an hour, not one a minute.
stalled=$(find "$SPOOL" "$WORK" -maxdepth 1 -name '*.eml' -mmin +60 2> /dev/null | wc -l)
if [ "$stalled" -gt 0 ]; then
    hour=$(date +%Y%m%d%H)
    if [ "$(head -1 "$STATE/stalled.hour" 2> /dev/null)" != "$hour" ]; then
        echo "$hour" > "$STATE/stalled.hour"
        log "queue stalled: $stalled sample(s) waiting for more than one hour (see the lines 'queue waiting' above for the reason)"
    fi
else
    rm -f "$STATE/stalled.hour"
fi
find "$SPOOL" "$WORK" -maxdepth 1 -name '*.eml' -mtime +3 -print 2> /dev/null | while IFS= read -r f; do
    rm -f "$f"
    log "dropped after 3 days in the queue: ${f##*/}"
done
# 2.18: the configuration file of the cPanel mode is put back if an update
# of cPanel ever removes or changes it (path and content kept by the
# installer).
if [ -f "$STATE/incd.php" ] && [ -f "$STATE/incd.path" ]; then
    incd=$(head -1 "$STATE/incd.path")
    if [ -n "$incd" ] && [ -d "$(dirname "$incd")" ] && ! cmp -s "$STATE/incd.php" "$incd"; then
        cat "$STATE/incd.php" > "$incd.spfbl-tmp" && chmod 644 "$incd.spfbl-tmp" && mv -f "$incd.spfbl-tmp" "$incd"
        log "configuration of the Roundcube of cPanel put back: $incd"
    fi
fi
# 2.24: the markasjunk driver of this integration is put back if an upgrade
# of Roundcube replaces the drivers folder of the plugin (path and content
# kept by the installer).
if [ -f "$STATE/driver.php" ] && [ -f "$STATE/driver.path" ]; then
    driver=$(head -1 "$STATE/driver.path")
    if [ -n "$driver" ] && [ -d "$(dirname "$driver")" ] && ! cmp -s "$STATE/driver.php" "$driver"; then
        cat "$STATE/driver.php" > "$driver.spfbl-tmp" && chmod 644 "$driver.spfbl-tmp" && mv -f "$driver.spfbl-tmp" "$driver"
        log "markasjunk driver of the Roundcube integration put back: $driver"
    fi
fi
# 2.22: the plugin block of the HestiaCP mode is put back when
# v-add-sys-roundcube overwrites config.inc.php. Only the block is added, never
# the file: it holds the des_key and the database password of the panel.
if [ -f "$STATE/hestia.block" ] && [ -f "$STATE/hestia.path" ]; then
    rcmain=$(head -1 "$STATE/hestia.path")
    marker=$(head -1 "$STATE/hestia.block")
    if [ -n "$rcmain" ] && [ -n "$marker" ] && [ -f "$rcmain" ] &&
       ! grep -qxF "$marker" "$rcmain"; then
        if awk -v bf="$STATE/hestia.block" '
                BEGIN { while ((getline l < bf) > 0) { block = block sep l; sep = "\n" } }
                { line[NR] = $0 }
                END {
                    last = NR
                    while (last > 0 && line[last] ~ /^[[:space:]]*$/) last--
                    close_tag = (last > 0 && line[last] ~ /^[[:space:]]*\?>[[:space:]]*$/)
                    for (i = 1; i <= NR; i++) {
                        if (close_tag && i == last) print block
                        print line[i]
                    }
                    if (!close_tag) print block
                }' "$rcmain" > "$rcmain.spfbl-tmp"; then
            chown --reference="$rcmain" "$rcmain.spfbl-tmp" 2> /dev/null
            chmod --reference="$rcmain" "$rcmain.spfbl-tmp" 2> /dev/null
            mv -f "$rcmain.spfbl-tmp" "$rcmain"
            log "plugin block put back in the Roundcube of HestiaCP: $rcmain"
        else
            rm -f "$rcmain.spfbl-tmp"
            log "could not put the plugin block back in $rcmain"
        fi
    fi
fi
# 2.18: daily samples per account (owner of the queued file); 0 or no file
# means no limit. Counters older than 2 days are removed.
limit=$(head -1 "$STATE/limit" 2> /dev/null | tr -cd '0-9')
limit=${limit:-0}
mkdir -p "$STATE/count"
find "$STATE/count" -type f -mtime +2 -delete 2> /dev/null
today=$(date +%Y%m%d)
if [ -z "$key" ]; then
    ls "$SPOOL"/*.eml > /dev/null 2>&1 && log "no SPFBL_KEY in $CONF: the queue waits"
    exit 0
fi
# Each new message is moved first into the root-only folder: from there on,
# the web server user cannot swap it for a link.
for f in "$SPOOL"/*.eml; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    mv -f "$f" "$WORK/" 2> /dev/null
done
for f in "$WORK"/*.eml; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    if [ -L "$f" ] || [ ! -f "$f" ] || [ "$(stat -c %h "$f")" != "1" ] || [ "$(stat -c %u "$f")" = "0" ]; then
        rm -f "$f"
        log "refused (not a regular file of a webmail user): ${f##*/}"
        continue
    fi
    owner=$(stat -c %u "$f")
    hash=$(sha256sum < "$f" | cut -c1-64)
    if [ -e "$STATE/sent/$hash" ]; then
        rm -f "$f"
        continue
    fi
    counter="$STATE/count/$owner.$today"
    if [ "$limit" -gt 0 ]; then
        count=$(head -1 "$counter" 2> /dev/null | tr -cd '0-9')
        if [ "${count:-0}" -ge "$limit" ]; then
            rm -f "$f"
            # One log line per account and day.
            if [ ! -e "$counter.logged" ]; then
                touch "$counter.logged"
                log "daily limit of $limit samples reached by the account $(id -nu "$owner" 2> /dev/null || echo "$owner"): further messages of today are discarded"
            fi
            continue
        fi
    fi
    out=$(curl ${ipv:+-$ipv} -s --connect-timeout 10 -m 180 -X POST -K /dev/fd/3 \
        -H "Content-Type: application/octet-stream" --data-binary @"$f" \
        "$SERVER/samples/upload/?name=roundcube.eml" 2> /dev/null \
        3<<< "header = \"Authorization: Bearer $key\"")
    result=$(printf '%s' "$out" | grep -o '"result" *: *"[A-Z_]*"' | head -1 | sed 's/.*"\([A-Z_]*\)"$/\1/')
    id=$(printf '%s' "$out" | grep -o '"id" *: *"[A-Za-z0-9]*"' | head -1 | sed 's/.*"\([A-Za-z0-9]*\)"$/\1/')
    case "$result" in
        OK)
            touch "$STATE/sent/$hash"
            rm -f "$f"
            count=$(head -1 "$counter" 2> /dev/null | tr -cd '0-9')
            echo $(( ${count:-0} + 1 )) > "$counter"
            log "sample sent: $id (account $(id -nu "$owner" 2> /dev/null || echo "$owner"))" ;;
        DUPLICATE)
            # 2.22 (27/12): the server already has this sample and answers
            # DUPLICATE with the one it has, so sending it again never
            # changes anything. Without this case it fell into the wait
            # below, which keeps the file and breaks out of the loop: a
            # single duplicate at the head of the queue stopped every other
            # sample for three days, one log line a minute, until the
            # retention sweep removed it. Found on a customer server on
            # 26/12, where the queue had been stuck since the first click.
            touch "$STATE/sent/$hash"
            rm -f "$f"
            log "sample already known by SPFBL, discarded: ${f##*/}" ;;
        EMPTY|TOO_LARGE|MSG|NOT_EML|NOT_SUPPORTED)
            rm -f "$f"
            log "sample refused by SPFBL ($result): ${f##*/}" ;;
        *)
            # BUSY, UNAVAILABLE, DISK, BILLING, CREDIT, SUSPENDED, a key
            # problem or no answer: the rest of the queue waits for the next
            # minute. Only codes that can change with time belong here; a
            # refusal that will never change has to remove the file above,
            # or it stops the queue behind it.
            log "queue waiting (${result:-no answer})"
            break ;;
    esac
done
exit 0
EOF
    chown root:root "$RC_SENDER"
    chmod 700 "$RC_SENDER"
    mkdir -p "$RC_SPOOL" "$RC_STATE"
    if [ "$RC_MODE" = "cpanel" ]; then
        # 2.18: the webmail of cPanel runs as the user of each account. Any
        # account drops a message; none lists, reads or removes the others.
        chown root:root "$RC_SPOOL"
        chmod 1733 "$RC_SPOOL"
    else
        chown "root:$RC_GROUP" "$RC_SPOOL"
        chmod 1730 "$RC_SPOOL"
    fi
    # Root-only work folder of the sender, always made here by root: one
    # with another owner is moved aside first.
    if [ -e "$RC_SPOOL/.work" ] || [ -L "$RC_SPOOL/.work" ]; then
        if [ -L "$RC_SPOOL/.work" ] || [ "$(stat -c %u "$RC_SPOOL/.work")" != "0" ]; then
            rm -rf "$RC_SPOOL/.work"
        fi
    fi
    mkdir -p "$RC_SPOOL/.work"
    chown root:root "$RC_SPOOL/.work"
    chmod 700 "$RC_SPOOL/.work"
    chown root:root "$RC_STATE"
    chmod 700 "$RC_STATE"
    printf '%s\n' "# Installed by spfbl.irondome.sh: Roundcube Spam button to SPFBL samples." \
        "* * * * * root $RC_SENDER > /dev/null 2>&1" > "$RC_CRON"
    chmod 644 "$RC_CRON"
}

function rc_install() {
    rc_select
    rc_key
    rc_write_scripts
    mkdir -p "$SPFBL_CONF_DIR"
    touch "$RC_RECORD"
    chmod 600 "$RC_RECORD"
    grep -q '^dir ' "$RC_RECORD" || echo "dir $RC_DIR" >> "$RC_RECORD"
    if [ "$RC_MODE" = "cpanel" ]; then
        rc_install_cpanel
        return 0
    fi
    # Turns markasjunk on only when it is off.
    local plugin_block="$RC_BEGIN
if (!in_array('markasjunk', (array) (\$config['plugins'] ?? []))) {
    \$config['plugins'][] = 'markasjunk';
}
$RC_END"
    rc_add_block "$RC_MAIN" "$plugin_block"
    # 2.22: HestiaCP overwrites config.inc.php, so the sender puts the block
    # back. Only the block: that file holds the des_key and the database
    # password of the panel.
    if [ "$RC_MODE" = "hestia" ]; then
        grep -q '^mode hestia$' "$RC_RECORD" || echo "mode hestia" >> "$RC_RECORD"
        printf '%s\n' "$plugin_block" > "$RC_STATE/hestia.block"
        printf '%s\n' "$RC_MAIN" > "$RC_STATE/hestia.path"
        chmod 600 "$RC_STATE/hestia.block" "$RC_STATE/hestia.path"
    fi
    if [ -n "$RC_OWN_DRIVER" ]; then
        # 2.24: PHP without shell_exec: the driver of this integration,
        # and no spam command at all.
        rc_write_driver
        rc_add_block "$RC_PLUGIN_CONF" "$RC_BEGIN
\$config['markasjunk_learning_driver'] = '$RC_DRIVER_NAME';
$RC_END"
    else
        rc_add_block "$RC_PLUGIN_CONF" "$RC_BEGIN
\$config['markasjunk_learning_driver'] = 'cmd_learn';
\$config['markasjunk_spam_cmd'] = '$RC_WRAPPER %f';
$RC_END"
    fi
    # 2.23: the webmail user really writes in the queue, checked as that
    # user. A wrong group here used to give a silent failure.
    rc_check_queue_access "$RC_POOL_USER"
    echo ""
    echo "The Roundcube Spam button to SPFBL samples was successfully installed!"
    echo ""
    echo "From now on, a message marked with the Spam button in $RC_DIR is"
    echo "queued by the webmail as $RC_GROUP, and root sends it to the SPFBL samples"
    echo "within a minute. Each sample is billed to the SPFBL account of this server."
    if [ "$RC_MODE" = "hestia" ]; then
        echo ""
        echo "HestiaCP overwrites $RC_MAIN when it upgrades"
        echo "Roundcube: the plugin block is put back within a minute, and the plugin"
        echo "configuration lives in $RC_PLUGIN_CONF, which the panel"
        echo "does not touch."
    fi
    echo ""
    echo "To see it working, mark a message as spam in the webmail and run:"
    echo "   journalctl -t spfbl-samples -n 20"
    echo "If PHP keeps the old configuration in cache (opcache), reload PHP-FPM or Apache."
    echo "To remove: $0 roundcube-remove"
}

function rc_install_cpanel() {
    # 2.18: only the own file in config/inc.d; no file of cPanel changes.
    local temp limit
    grep -q '^mode cpanel$' "$RC_RECORD" || echo "mode cpanel" >> "$RC_RECORD"
    temp=$(mktemp) || fail "Could not create a temporary file."
    rc_incd_content > "$temp"
    if [ -f "$RC_INCD" ] && cmp -s "$temp" "$RC_INCD"; then
        echo "Already configured: $RC_INCD"
    else
        grep -qxF "created $RC_INCD" "$RC_RECORD" || echo "created $RC_INCD" >> "$RC_RECORD"
        cat "$temp" > "$RC_INCD"
        chown root:root "$RC_INCD"
        chmod 644 "$RC_INCD"
        rc_lint "$RC_INCD" ""
        echo "Configured: $RC_INCD"
    fi
    # Copy for the sender, which puts the file back if cPanel removes it.
    cat "$temp" > "$RC_STATE/incd.php"
    echo "$RC_INCD" > "$RC_STATE/incd.path"
    chmod 600 "$RC_STATE/incd.php" "$RC_STATE/incd.path"
    rm -f "$temp"
    # Daily limit per account: SPFBL_RC_LIMIT, or the one already written,
    # or the default.
    limit="$SPFBL_RC_LIMIT"
    [ -n "$limit" ] || limit=$(head -1 "$RC_STATE/limit" 2> /dev/null)
    [ -n "$limit" ] || limit="$RC_LIMIT_DEFAULT"
    [[ $limit =~ ^[0-9]+$ ]] || fail "SPFBL_RC_LIMIT must be a number (0 for no limit)."
    echo "$limit" > "$RC_STATE/limit"
    chmod 600 "$RC_STATE/limit"
    echo ""
    echo "The Roundcube Spam button to SPFBL samples was successfully installed!"
    echo ""
    echo "From now on, a message marked with the Spam button in the webmail of cPanel"
    echo "goes to the SPFBL samples within a minute, billed to the SPFBL account of this"
    echo "server; the SpamAssassin learning of cPanel goes on as before."
    if [ "$limit" -gt 0 ]; then
        echo "Limit: $limit samples a day per cPanel account (change with"
        echo "SPFBL_RC_LIMIT=<number> $0 roundcube; 0 means no limit)."
    else
        echo "No daily limit per cPanel account."
    fi
    echo "Log: syslog with the tag spfbl-samples (journalctl -t spfbl-samples)."
    echo "To remove: $0 roundcube-remove"
}

function rc_remove() {
    if ! rc_installed; then
        echo "The Roundcube integration is not installed on this host."
        return 0
    fi
    # 2.18: the sender stops first. Without the cron and the copy of the
    # inc.d file, a sender of the minute cannot put back the configuration
    # of the cPanel mode while it is removed; a sender already running is
    # waited for (its lock), for up to a minute.
    rm -f "$RC_CRON" "$RC_STATE/incd.php" "$RC_STATE/incd.path" \
          "$RC_STATE/hestia.block" "$RC_STATE/hestia.path" \
          "$RC_STATE/driver.php" "$RC_STATE/driver.path"
    if [ -d "$RC_STATE" ] && command -v flock > /dev/null 2>&1; then
        { flock -w 60 8 || true; } 8> "$RC_STATE/lock"
    fi
    local line file backup
    while IFS= read -r line; do
        case "$line" in
            "created "*)
                file="${line#created }"
                rm -f "$file" && echo "Removed: $file" ;;
            "dir "*|"mode "*) ;;
            *)
                file="$line"
                [ -f "$file" ] && grep -qxF "$RC_BEGIN" "$file" || continue
                backup="$file.spfbl-$(date +%Y%m%d%H%M%S)"
                cp -p "$file" "$backup"
                rc_strip "$file" > "$file.spfbl-tmp" && cat "$file.spfbl-tmp" > "$file"
                rm -f "$file.spfbl-tmp"
                rc_lint "$file" "$backup"
                echo "Restored: $file (backup: $backup)" ;;
        esac
    done < "$RC_RECORD"
    local waiting
    waiting=$(find "$RC_SPOOL" -name '*.eml' 2> /dev/null | wc -l)
    [ "$waiting" -gt 0 ] && echo "Messages still in the queue were discarded: $waiting."
    rm -f "$RC_CRON" "$RC_WRAPPER" "$RC_SENDER" "$RC_RECORD"
    rm -rf "$RC_SPOOL" "$RC_STATE"
    echo "Roundcube integration removed. $SPFBL_CONF and its key were kept."
}

if [ "$(id -u)" -ne 0 ]; then
    echo "This script must run as root."
    exit 1
fi

function usage() {
    echo "*** Without parameters: compatibility check and a menu with the options of this host."
    echo "*** Usage: $0 [install|update|uninstall|firewall] [SPAMCENTER_API_KEY]"
    echo "*** Gateway in steps: $0 [prepare [SPAMCENTER_API_KEY]|switch|rollback]"
    echo "*** SPFBL client configuration only: $0 config"
    echo "*** Change the SPFBL access key of this server: $0 key"
    echo "*** Show the control panel and mail server found (changes nothing): $0 detect"
    echo "*** Spamcenter API key of the SPFBL account only: $0 spamcenter"
    echo "*** Diagnose the connection of this host to SPFBL (changes nothing): $0 diagnose"
    echo "*** Roundcube Spam button to the SPFBL samples: $0 [roundcube|roundcube-remove]"
}

function menu() {
    # Without parameters: the same check of "detect" and a menu with the
    # options that make sense on this host. The choice becomes the
    # parameter and follows the same path of the command given directly.
    # With "curl | bash", stdin is the script itself: the menu reads the
    # terminal. Without a terminal (cron, automation), only the usage.
    if ! (exec < /dev/tty) 2> /dev/null; then
        usage
        exit 1
    fi
    echo "SPFBL Irondome $IRONDOME_VERSION powered by SPFBL.net"
    echo ""
    detect_report
    local options=() labels=()
    if detect_installed; then
        options+=(update uninstall config key spamcenter firewall diagnose)
        labels+=("Update" "Uninstall" "Configure the SPFBL client" "Change the SPFBL access key" "Spamcenter API key" "Firewall" "Diagnose the connection to SPFBL")
        if [ "$PANEL" = "gateway" ]; then
            options+=(switch rollback)
            labels+=("Switch port 25 to the gateway" "Rollback port 25 to Postfix")
        fi
    elif select_mode; then
        echo "Irondome installation: not found"
        options+=(install firewall diagnose)
        labels+=("Install" "Firewall only" "Diagnose the connection to SPFBL")
        if [ "$PANEL" = "gateway" ]; then
            options+=(prepare)
            labels+=("Prepare the gateway in steps (port 25 is switched later)")
        fi
    else
        # Not installed and not supported: the check above already says why.
        # 2.17: the Roundcube integration stays available (logical vaccines
        # only, without the Irondome).
        echo ""
        echo "The Roundcube integration below does not need the Irondome."
    fi
    # 2.17: always offered; the support is checked when it is chosen.
    if rc_installed; then
        options+=(roundcube roundcube-remove)
        labels+=("Roundcube Spam button to SPFBL samples (reconfigure)" "Remove the Roundcube Spam button integration")
    else
        options+=(roundcube)
        labels+=("Roundcube Spam button to SPFBL samples")
    fi
    echo ""
    local i
    for i in "${!options[@]}"; do
        echo "  $((i + 1))) ${labels[$i]}"
    done
    echo "  0) Exit"
    local choice
    while true; do
        read -r -p "Choose an option: " choice < /dev/tty || exit 1
        if [ "$choice" = "0" ]; then
            exit 0
        elif [[ $choice =~ ^[0-9]+$ ]] && [ "$choice" -ge 1 ] && [ "$choice" -le "${#options[@]}" ]; then
            MENU_CHOICE="${options[$((choice - 1))]}"
            break
        else
            echo "Invalid option."
        fi
    done
    if [ "$MENU_CHOICE" = "roundcube-remove" ]; then
        read -r -p "Remove the Roundcube Spam button integration? [y/N] " choice < /dev/tty || exit 1
        case "$choice" in
            y|Y|yes|YES) ;;
            *) echo "Nothing was changed."; exit 0 ;;
        esac
    fi
    if [ "$MENU_CHOICE" = "uninstall" ]; then
        read -r -p "Remove the SPFBL Irondome from this host? [y/N] " choice < /dev/tty || exit 1
        case "$choice" in
            y|Y|yes|YES) ;;
            *) echo "Nothing was changed."; exit 0 ;;
        esac
    fi
    echo ""
}

if [ -z "$1" ]; then
    menu
    set -- "$MENU_CHOICE"
fi

if [ -n "$2" ]; then
    case "$1" in
        install|update|prepare)
            # Same format as the Spamcenter panel shows (UUID); uppercase is accepted.
            set -- "$1" "$(echo "$2" | tr 'A-F' 'a-f')"
            if ! spamcenter_valid_key "$2"; then
                echo "This is not a valid Spamcenter API key."
                exit 1
            fi
            SPAMCENTER_KEY="$2"
        ;;
        *)
            echo "*** The Spamcenter API key is only accepted by install, update and prepare."
            exit 1
    esac
fi

case "$1" in
    install)
        echo "[install] Installing SPFBL Irondome powered by SPFBL.net"
        # Any failure from here on offers the connection diagnosis.
        DIAG_ACTION="install"
        trap 'diag_offer $?' EXIT
        detect_panel
        install
        # Reaching here is success: every failure above leaves by exit.
        exit 0
    ;;
    update)
        echo "[update] Updating SPFBL Irondome powered by SPFBL.net"
        # Any failure from here on offers the connection diagnosis.
        DIAG_ACTION="update"
        trap 'diag_offer $?' EXIT
        require_installed
        update
        # Reaching here is success: every failure above leaves by exit.
        exit 0
    ;;
    uninstall)
        echo "[uninstall] Uninstalling SPFBL Irondome powered by SPFBL.net"
        require_installed
        uninstall
    ;;
    firewall)
        echo "[firewall] Installing SPFBL Firewall powered by SPFBL.net"
        detect_panel
        firewall
    ;;
    prepare)
        echo "[prepare] Preparing SPFBL Irondome gateway powered by SPFBL.net"
        detect_panel
        prepare
    ;;
    switch)
        echo "[switch] Switching port 25 to SPFBL Irondome gateway powered by SPFBL.net"
        require_installed
        switch
    ;;
    rollback)
        echo "[rollback] Giving port 25 back to the mail server behind the gateway"
        # Emergency path: only the files of the gateway are needed.
        require_installed
        rollback
    ;;
    config)
        echo "[config] Configuring the SPFBL client powered by SPFBL.net"
        config
    ;;
    key)
        echo "[key] Changing the SPFBL access key of this server"
        if ! (exec < /dev/tty) 2> /dev/null; then
            echo "No terminal to ask for the key. Run: SPFBL_KEY=... $0 config"
            exit 1
        fi
        echo "Create an access key in the SPFBL panel (Access keys) for this server."
        read -rs -p "New SPFBL access key: " SPFBL_KEY < /dev/tty
        echo ""
        if [ -z "$SPFBL_KEY" ]; then
            echo "Nothing was changed."
            exit 0
        fi
        # The same path of "config", with the new key in place of the one in the file.
        config
    ;;
    detect)
        echo "[detect] Control panel and mail server of this host (nothing is changed)"
        detect_report
    ;;
    diagnose)
        echo "[diagnose] Connection of this host to SPFBL (nothing is changed)"
        diagnose
        exit $?
    ;;
    spamcenter)
        echo "[spamcenter] Configuring the Spamcenter API key of the SPFBL account"
        spamcenter_sync
    ;;
    roundcube)
        echo "[roundcube] Roundcube Spam button to SPFBL samples powered by SPFBL.net"
        rc_install
    ;;
    roundcube-remove)
        echo "[roundcube-remove] Removing the Roundcube Spam button integration"
        rc_remove
    ;;
    *)
        usage
        exit 1
esac
