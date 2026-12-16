### Title: Doppeldomain 
### Author: ckmdevs
### Usage: Check GitHub
### Version: 0.2.1

import argparse
import base64
import concurrent.futures
import csv,ipaddress
import json
import os,sys
import re
import time
import dns.resolver
import mmh3
import requests

from datetime import datetime,timezone
from rich import box
from rich.console import Console
from rich.table import Table

console = Console()
DEBUG = False   #flip this to see whats going on

HOMOGLYPHS = {"o":["0"], "l":["1","i"], "i":["1","l"],
              "e":["3"],"a":["4","@"],
              "s":["5"]}
KEYWORDS = ["login","secure","account","verify","support","update","auth","portal"]   #todo add more? billing, pay, mail
TLDS = ['.com','.net','.org','.io','.co','.info','.xyz','.online']
PARKED_NS = ("sedoparking.com","parkingcrew.net","bodis.com","dan.com","afternic.com")
#UA = "Doppeldomain/1.0"
#TIMEOUT = 3


def generate_permutations(domain):
    parts = domain.lower().strip().split(".")
    name = parts[0]
    orig_tld = "." + ".".join(parts[1:]) if len(parts) > 1 else ".com"
    perms = set()

    for i in range(len(name)):
        perms.add(name[:i] + name[i+1:] + orig_tld)
        if i < len(name)-1:
            swapped = list(name)                                              ### omissions + typos
            swapped[i],swapped[i+1] = swapped[i+1],swapped[i]
            perms.add("".join(swapped)+orig_tld)

    for i,char in enumerate(name):
        for sub in HOMOGLYPHS.get(char,[]):                                  ### homoglyphs 
            perms.add(name[:i]+sub+name[i+1:]+orig_tld)


    for kw in KEYWORDS:
        perms.add(f"{name}-{kw}{orig_tld}")
        perms.add(f"{name}{kw}{orig_tld}")                                      ### tld swaps & combo squating
    for tld in TLDS:
        if tld != orig_tld:
            perms.add(name+tld)

    perms.discard(domain.lower())
    #print(len(perms))
    return sorted(perms)

def get_favicon_hash(url):
    try:
        r = requests.get(url+"/favicon.ico",timeout=3,headers={"User-Agent":"Doppeldomain/1.0"})
        if r.status_code==200 and r.content:
            return mmh3.hash(base64.encodebytes(r.content))
    except:
        pass
    return None

#old version, kept incase the new one breaks
#def get_asn_old(ip):
#    r = requests.get("https://ipinfo.io/"+ip+"/org")
#    return r.text

def get_asn(ip):
    try:
        if ipaddress.ip_address(ip).is_private:
            return "SINKHOLED"
        rev = ".".join(reversed(ip.split(".")))
        ans = dns.resolver.resolve(rev+".origin.asn.cymru.com","TXT")
        asn = str(ans[0]).strip('"').split(" | ")[0]                                    ### gets asn
        org_ans = dns.resolver.resolve("AS"+asn+".asn.cymru.com","TXT")
        org = str(org_ans[0]).strip('"').split(" | ")[-1]
        return f"AS{asn} ({org[:18]})"
    except:
        return "-"

def get_rdap_age_days(domain):
    try:
        r = requests.get("https://rdap.org/domain/"+domain,timeout=4)
        if r.status_code==200:
            for event in r.json().get("events",[]):
                if event.get("eventAction")=="registration":                                              ### checks rdap registry
                    reg_date = datetime.fromisoformat(event["eventDate"].replace("Z","+00:00"))
                    return (datetime.now(timezone.utc)-reg_date).days
    except:
        pass
    return None

def query_crt_sh(keyword):
    found=set()
    try:
        r = requests.get("https://crt.sh/?q=%25"+keyword+"%25&output=json",timeout=8)
        if r.status_code==200:
            for entry in r.json():                                                                  ### quereis crt.sh
                for name in entry.get("name_value","").splitlines():
                    found.add(name.lstrip("*.").lower())
    except:
        pass
    return found

def scan_candidate(domain,target_fav,ct_hits,nameservers=None):
    resolver = dns.resolver.Resolver(configure = not bool(nameservers))
    if nameservers:
        resolver.nameservers = nameservers
    resolver.timeout=2.0
    resolver.lifetime = 2.0

    ips,mx,ns = [],[],[]
    spf=False

    try:
        ips = [str(r) for r in resolver.resolve(domain,"A")]
    except:
        pass
    try:
        mx = [str(r.exchange).rstrip(".") for r in resolver.resolve(domain,"MX")]
    except:
        pass
    try:
        ns = [str(r).rstrip(".") for r in resolver.resolve(domain,"NS")]
    except:
        pass

    if DEBUG: print(domain,ips,mx,ns)
                                                                                                    ### Skips completely dead domains UNLESS its seen in ct logs
    has_ct = domain in ct_hits
    if not ips and not mx and not ns and not has_ct:
        return None

    try:
        for txt in resolver.resolve(domain,"TXT"):
            if "v=spf1" in str(txt).lower():
                spf=True
    except:
        pass

    is_sinkholed = any(ipaddress.ip_address(ip).is_private for ip in ips)
    parked = any(p in n.lower() for n in ns for p in PARKED_NS)
    fav_match = False
    if ips and not is_sinkholed and target_fav != None:
        cand_fav = get_favicon_hash("https://"+domain)
        fav_match = (cand_fav == target_fav)
    age_days = get_rdap_age_days(domain) if (ips or mx) else None
    asn = get_asn(ips[0]) if ips else "-"

    if is_sinkholed:
        risk="LOW (SINKHOLED)"
    elif parked:
        risk = "LOW (PARKED)"
    elif fav_match or (age_days != None and age_days < 30 and (ips or mx)):
        risk = "HIGH"
    elif ips and (mx or spf or has_ct):                                                                     ### Risk scorings
        risk = "HIGH"
    elif ips or mx or has_ct:
        risk="MEDIUM"
    else:
        risk = "LOW"

    #print(domain,risk)
    return {
        "domain":domain,
        "risk":risk,
        "ip":ips[0] if ips else "-",
        "asn":asn,
        "mx_spf":("MX" if mx else "-")+"/"+("SPF" if spf else "-"),
        "ct_cert":"YES" if has_ct else "NO",
        "age_days":age_days if age_days != None else "-",
        "fav_clone":"YES" if fav_match else "NO",
    }


def main():
    parser = argparse.ArgumentParser(description="Doppeldomain")
    parser.add_argument("domain",help="Target domain to protect (e.g., example.com)")
    parser.add_argument("--json",help="Export results to JSON file")
    parser.add_argument("--csv",help="Export results to CSV file")
    parser.add_argument("--dns",help="Custom DNS server to bypass local sinkholes (e.g., 1.1.1.1)")
    args = parser.parse_args()
    target = args.domain.lower().strip()
    base_name = target.split(".")[0]
    custom_ns = [args.dns] if args.dns else None
    console.print(f"[bold white][+] Fingerprinting target: {target}[/bold white]")
    target_fav = get_favicon_hash("https://"+target)
    console.print("[bold white][+] Querying crt.sh CT logs...[/bold white]")
    ct_hits = query_crt_sh(base_name)
    candidates = generate_permutations(target)
    #console.print(candidates)
    console.print(f"[bold white][+] Scanning {len(candidates)} domain concurrently...[/bold white]\n")
    results=[]
    with concurrent.futures.ThreadPoolExecutor(max_workers=25) as executor:
        futures = {executor.submit(scan_candidate,d,target_fav,ct_hits,custom_ns):d for d in candidates}
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                results.append(res)

    #sort high first then medium then the rest
    results.sort(key=lambda x:(0 if "HIGH" in x["risk"] else 1 if "MEDIUM" in x["risk"] else 2,x["domain"]))
    table = Table(title=f"Doppeldomain results for {target} ({len(results)} active hits)",box=box.SIMPLE,expand=False)
    for col in ["Domain","Risk","IP","ASN","MX/SPF","CT","Age","Clone"]:
        table.add_column(col,no_wrap=True)

    for r in results:
        color = "red" if "HIGH" in r["risk"] else "yellow" if "MEDIUM" in r["risk"] else "green"
        table.add_row(
            r["domain"],
            f"[{color}]{r['risk']}[/{color}]",
            r["ip"],
            r["asn"],
            r["mx_spf"],
            r["ct_cert"],
            str(r["age_days"]),
            r["fav_clone"]
        )

    console.print(table)

    if args.json:
        with open(args.json,"w",encoding="utf-8") as f:
            json.dump(results,f,indent=2)
        console.print(f"[bold white][+] Saved JSON report to {args.json}[/bold white]")

    if args.csv and results:
        with open(args.csv,"w",newline="",encoding="utf-8") as f:
            writer = csv.DictWriter(f,fieldnames=results[0].keys())
            writer.writeheader()
            writer.writerows(results)
        console.print(f"[bold white][+] Saved CSV report to {args.csv}[/bold white]")

if __name__ == "__main__":
    main()