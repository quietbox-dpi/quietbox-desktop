//! Diverts the first packets of outgoing HTTP/HTTPS, QUIC and Discord voice connections to our
//! queue. The rules use `bypass`, so traffic flows normally when nobody is listening. Also sends DNS
//! to our stub.
use std::{io::{self, Write}, net::IpAddr, process::{Command, Stdio}};

pub const QUEUE: u16 = 2054;
/// Set on packets we inject so they are not queued again.
pub const MARK: u32 = 0x4000_0000;
/// Not queued again either, but seen by conntrack.
pub const MARK_TRACKED: u32 = MARK | 0x2000_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Nftables,
    Iptables,
}

/// Sends all plain DNS of this computer to local ports.
#[derive(Clone, Copy, Debug)]
pub struct Dns {
    pub v4: u16,
    pub v6: Option<u16>,
    /// A plain upstream, which must stay reachable for the stub.
    pub except: Option<IpAddr>,
}

impl Dns {
    /// Port and exempt address of one IP version.
    fn family(&self, v6: bool) -> Option<(u16, Option<IpAddr>)> {
        Some((if v6 { self.v6? } else { self.v4 }, self.except.filter(|ip| ip.is_ipv6() == v6)))
    }
}

fn nft_rules(dns: Option<Dns>) -> String {
    let mut redirect = String::new();
    for (v6, family, ip) in [(false, "ipv4", "ip"), (true, "ipv6", "ip6")] {
        if let Some((port, except)) = dns.and_then(|d| d.family(v6)) {
            let except = except.map(|a| format!("{ip} daddr != {a} ")).unwrap_or_default();
            redirect += &format!("    oifname != \"lo\" meta nfproto {family} {except}meta l4proto {{ tcp, udp }} th dport 53 redirect to :{port}\n");
        }
    }
    // After NAT (priority 102). Injected packets skip conntrack, which would otherwise see fakes
    // as invalid and the ICMP errors of low-TTL fakes as related to the connection. UDP behind our
    // NAT, such as from containers, is left alone: conntrack could not map the replies back.
    format!(
        "table inet quietbox {{}}
delete table inet quietbox
table inet quietbox {{
  chain post {{
    type filter hook postrouting priority 102; policy accept;
    oifname != \"lo\" meta mark & {MARK:#x} == 0 tcp dport {{ 80, 443 }} ct original packets 1-9 queue num {QUEUE} bypass
    oifname != \"lo\" meta mark & {MARK:#x} == 0 udp dport {{ 443, 19294-19344, 50000-50100 }} ct status & snat == 0 ct original packets 1-9 queue num {QUEUE} bypass
  }}
  chain out {{
    type filter hook output priority -402; policy accept;
    meta mark & {MARK_TRACKED:#x} == {MARK:#x} notrack
  }}
  chain pre {{
    type filter hook prerouting priority -102; policy accept;
    icmp type time-exceeded ct state invalid drop
    icmpv6 type time-exceeded ct state invalid drop
  }}
  chain dns {{
    type nat hook output priority -100; policy accept;
{redirect}  }}
}}
"
    )
}

fn run(cmd: &str, args: &[&str], input: &str) -> io::Result<()> {
    let mut c = Command::new(cmd).args(args).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn()?;
    c.stdin.take().expect("piped").write_all(input.as_bytes())?;
    let out = c.wait_with_output()?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    Err(io::Error::other(format!("{cmd}: {}", err.lines().next().unwrap_or("failed"))))
}

/// (table, built-in chain, rules of our chain)
fn ipt_rules(dns: Option<(u16, Option<IpAddr>)>) -> [(&'static str, &'static str, Vec<String>); 3] {
    let m = format!("{MARK:#x}/{MARK:#x}");
    let redirect = dns.map_or(vec![], |(port, except)| {
        let except = except.map(|a| format!("! -d {a} ")).unwrap_or_default();
        ["tcp", "udp"].map(|p| format!("! -o lo {except}-p {p} --dport 53 -j REDIRECT --to-ports {port}")).to_vec()
    });
    [
        ("mangle", "POSTROUTING", [("tcp", "80,443"), ("udp", "443,19294:19344,50000:50100 -m addrtype --src-type LOCAL")].map(|(p, ports)| format!("! -o lo -p {p} -m multiport --dports {ports} -m connbytes --connbytes-dir original --connbytes-mode packets --connbytes 1:9 -m mark ! --mark {m} -j NFQUEUE --queue-num {QUEUE} --queue-bypass")).to_vec()),
        ("raw", "OUTPUT", vec![format!("-m mark --mark {MARK:#x}/{MARK_TRACKED:#x} -j CT --notrack")]),
        ("nat", "OUTPUT", redirect),
    ]
}

fn ipt(cmd: &str, table: &str, args: &str) -> io::Result<()> {
    run(cmd, &["-w", "-t", table].into_iter().chain(args.split(' ')).collect::<Vec<_>>(), "")
}

/// Installs the rules with nftables, or with iptables where nftables is missing or refuses.
pub fn install(dns: Option<Dns>) -> io::Result<Kind> {
    remove();
    let nft = match run("nft", &["-f", "-"], &nft_rules(dns)) {
        Ok(()) => return Ok(Kind::Nftables),
        Err(e) => e,
    };
    let v4 = install_iptables("iptables", dns.and_then(|d| d.family(false)));
    // systems without IPv6 have nothing to filter there
    let _ = v4.is_ok().then(|| install_iptables("ip6tables", dns.and_then(|d| d.family(true))));
    match v4 {
        Ok(()) => Ok(Kind::Iptables),
        Err(e) => {
            remove();
            Err(io::Error::other(format!("no usable firewall ({nft}; {e})")))
        }
    }
}

fn install_iptables(cmd: &str, dns: Option<(u16, Option<IpAddr>)>) -> io::Result<()> {
    for (table, hook, rules) in ipt_rules(dns) {
        ipt(cmd, table, "-N QUIETBOX")?;
        for rule in rules {
            ipt(cmd, table, &format!("-A QUIETBOX {rule}"))?;
        }
        ipt(cmd, table, &format!("-I {hook} -j QUIETBOX"))?;
    }
    Ok(())
}

/// Removes whatever `install` may have added. Missing rules are fine.
pub fn remove() {
    let _ = run("nft", &["delete", "table", "inet", "quietbox"], "");
    for cmd in ["iptables", "ip6tables"] {
        for (table, hook, _) in ipt_rules(None) {
            if ipt(cmd, table, "-n -L QUIETBOX").is_ok() {
                let _ = ipt(cmd, table, &format!("-D {hook} -j QUIETBOX"));
                let _ = ipt(cmd, table, "-F QUIETBOX");
                let _ = ipt(cmd, table, "-X QUIETBOX");
            }
        }
    }
}
