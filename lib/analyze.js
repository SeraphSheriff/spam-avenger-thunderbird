/* Spam Avenger for Thunderbird — analysis engine.
 * Ported from spamfighter.py. No dependencies, no network except
 * RDAP + DNS-over-HTTPS lookups of the SPAMMER's IP.
 * Works in the browser extension and in Node (for tests).
 */
(function () {
  "use strict";

  var RDAP_BASES = [
    "https://rdap.arin.net/registry/ip/",
    "https://rdap.db.ripe.net/ip/",
    "https://rdap.apnic.net/ip/",
    "https://rdap.lacnic.net/rdap/ip/",
    "https://rdap.afrinic.net/rdap/ip/"
  ];

  // Network lookups are OPT-IN (ATN review of v1.0.92, Dec
  // 2026): this flag defaults to OFF, and while it is off no
  // network request leaves this module at all — fetchJson
  // below resolves null immediately, which every caller
  // already treats as "no data", so analysis simply runs
  // with the same results as when every lookup fails. The
  // panel sets the flag from a stored user preference when
  // the user turns "Network lookups" on.
  var netLookupsAllowed = false;

  // Reporter masking preference (v1.0.97, the Gmail
  // build's RC06): ON by default — the panel's "Mask my
  // email address in report samples" toggle sets it
  // from the stored "saMaskRecipient" pref, and
  // analyze() stamps it onto every analysis, where
  // evidenceHeaders reads it (masking applies unless
  // a.maskRecipient === false).
  var maskRecipientPref = true;

  // Never generate complaints against the big mailbox providers' own
  // infrastructure — their IPs show up in headers for YOUR OWN mail too.
  var PROVIDER_WHITELIST = [
    "google.com", "googlemail.com", "outlook.com", "hotmail.com",
    "live.com", "microsoft.com", "yahoo.com", "aol.com", "icloud.com",
    "me.com", "mac.com", "apple.com", "proton.me", "protonmail.com", "zoho.com"
  ];

  var SKETCHY_TLDS = ["shop", "top", "xyz", "click", "buzz", "lol", "gdn",
    "win", "bid", "loan", "men", "stream", "sbs", "quest"];

  var URL_RE = /https?:\/\/[^\s<>"']+/g;

  function isPrivateIp(ip) {
    var parts = String(ip).split(".");
    if (parts.length !== 4) return true;
    var n = parts.map(function (p) { return parseInt(p, 10); });
    if (n.some(function (p) { return isNaN(p) || p < 0 || p > 255; })) return true;
    var a = n[0], b = n[1];
    return (a === 10 || a === 127 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168));
  }

  // Split raw message text into unfolded headers [{name, value}, ...].
  function parseHeaders(rawText) {
    var head = String(rawText).split(/\r?\n\r?\n/)[0] || "";
    var headers = [];
    var current = null;
    head.split(/\r?\n/).forEach(function (line) {
      if (/^[ \t]/.test(line) && current) {
        current.value += " " + line.trim();
      } else {
        var m = line.match(/^([^:]+):\s*(.*)$/);
        if (m) {
          current = { name: m[1].toLowerCase(), value: m[2] };
          headers.push(current);
        } else {
          current = null;
        }
      }
    });
    return headers;
  }

  function getAll(headers, name) {
    return headers.filter(function (h) { return h.name === name; })
      .map(function (h) { return h.value; });
  }

  function getFirst(headers, name) {
    var all = getAll(headers, name);
    return all.length ? all[0] : "";
  }

  // First public IPv4 in the oldest Received header (ingress hop).
  // Tries bracketed IPs first (highest confidence), then bare IPs.
  function originIp(headers) {
    var recvd = getAll(headers, "received");
    var bracketPat = /\[(\d{1,3}(?:\.\d{1,3}){3})\]/g;
    var barePat = /(?:^|[^0-9.])([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?![0-9.])/g;
    function validIp(ip) {
      var parts = String(ip).split(".");
      if (parts.length !== 4) return false;
      return parts.every(function (p) {
        return /^\d{1,3}$/.test(p) && parseInt(p, 10) <= 255;
      });
    }
    function candsFrom(text, pat) {
      var cands = [], m;
      pat.lastIndex = 0;
      while ((m = pat.exec(text))) {
        if (validIp(m[1]) && !isPrivateIp(m[1])) cands.push(m[1]);
      }
      return cands;
    }
    function sweep(pat) {
      var cands = [];
      if (recvd.length) {
        cands = candsFrom(recvd[recvd.length - 1], pat);
      }
      for (var i = 0; i < recvd.length && !cands.length; i++) {
        cands = candsFrom(recvd[i], pat);
      }
      return cands;
    }
    var cands = sweep(bracketPat);
    if (!cands.length) cands = sweep(barePat);
    return cands.length ? cands[0] : null;
  }

  function fetchJson(url, timeoutMs) {
    // The single choke point for every network path in this
    // module (IP RDAP, reverse DNS, domain RDAP + the IANA
    // bootstrap, website/MX DNS, Cloudflare-fronting checks):
    // with opt-in lookups off, resolve null without fetching.
    if (!netLookupsAllowed) return Promise.resolve(null);
    return new Promise(function (resolve) {
      var done = false;
      var timer = setTimeout(function () {
        if (!done) { done = true; resolve(null); }
      }, timeoutMs || 8000);
      fetch(url, { headers: { "Accept": "application/json" } })
        .then(function (res) {
          if (done) return;
          done = true;
          clearTimeout(timer);
          resolve(res.ok ? res.json().catch(function () { return null; }) : null);
        })
        .catch(function () {
          if (!done) { done = true; clearTimeout(timer); resolve(null); }
        });
    });
  }

  function rdapLookup(ip) {
    var chain = Promise.resolve(null);
    RDAP_BASES.forEach(function (base) {
      chain = chain.then(function (found) {
        if (found) return found;
        return fetchJson(base + encodeURIComponent(ip), 8000);
      });
    });
    return chain;
  }

  function vcardEmail(vcardArray) {
    if (!vcardArray || vcardArray.length < 2) return null;
    var props = vcardArray[1] || [];
    for (var i = 0; i < props.length; i++) {
      var item = props[i];
      if (Array.isArray(item) && item.length >= 4 && item[0] === "email") {
        return item[3];
      }
    }
    return null;
  }

  // Every email a vCard publishes, in record order —
  // vcardEmail above keeps the first-only behavior its
  // fact-field callers (registrant email) rely on; abuse
  // contact selection below needs the whole list.
  function vcardEmails(vcardArray) {
    var out = [];
    if (!vcardArray || vcardArray.length < 2) return out;
    var props = vcardArray[1] || [];
    for (var i = 0; i < props.length; i++) {
      var item = props[i];
      if (Array.isArray(item) && item.length >= 4 &&
          item[0] === "email" && item[3]) {
        out.push(String(item[3]));
      }
    }
    return out;
  }

  // A registry-record artifact, not a desk: some
  // registries stamp a hostmaster placeholder address on
  // their IRT/abuse objects — APNIC's records carry
  // hm-changed@<registry> ("hostmaster changed"), a
  // bookkeeping address nobody reads complaints at. The
  // Dec 4 2026 field case: a network complaint for a
  // Vietnamese source IP went to hm-changed@vnnic.vn,
  // the only address on the block's IRT object. An
  // address whose local part carries "changed" as a
  // whole token (hm-changed, changed, mail-changed) is
  // one of these placeholders, never an abuse contact.
  function isRegistryArtifactEmail(email) {
    var local = String(email || "").split("@")[0].toLowerCase();
    return /(^|[._-])changed([._-]|$)/.test(local);
  }

  // The abuse contact a vCard actually offers: artifact
  // addresses are screened out first; among what remains,
  // an address that names the desk (abuse / spam / phish /
  // fraud / security in the local part) wins over a
  // generic first-listed one. Null when the vCard
  // publishes nothing usable — the callers then fall
  // through to the next entity or the remarks scan, and
  // a record whose only "abuse" address is an artifact
  // yields NO email target rather than a mailed artifact.
  function abuseEmailOf(vcardArray) {
    var emails = vcardEmails(vcardArray).filter(function (e) {
      return !isRegistryArtifactEmail(e);
    });
    if (!emails.length) return null;
    for (var i = 0; i < emails.length; i++) {
      var local = emails[i].split("@")[0].toLowerCase();
      if (/abuse|spam|phish|fraud|security/.test(local)) {
        return emails[i];
      }
    }
    return emails[0];
  }

  function vcardFn(vcardArray) {
    if (!vcardArray || vcardArray.length < 2) return null;
    var props = vcardArray[1] || [];
    for (var i = 0; i < props.length; i++) {
      var item = props[i];
      if (Array.isArray(item) && item.length >= 4 && item[0] === "fn") {
        return item[3];
      }
    }
    return null;
  }

  // v1.0.71: last-resort abuse contact — some registries never
  // fill the structured abuse entity and instead write the
  // address into a free-text RDAP remark. The GhostyNet case
  // (AFRINIC block 196.251.121.0/24, Nov 4 2026): the record's
  // only abuse pointer was a remarks line, "Abuse email:
  // ghostynet@airmail.cc", so every structured-field reader
  // reported "not published". Scan remarks ONLY when the
  // remark is about abuse, so an unrelated remark that merely
  // contains an email address never surfaces as a contact.
  function abuseEmailInRemarks(obj) {
    var remarks = (obj && obj.remarks) || [];
    for (var i = 0; i < remarks.length; i++) {
      var r = remarks[i] || {};
      var parts = [];
      if (r.title) parts.push(String(r.title));
      if (Array.isArray(r.description)) {
        for (var j = 0; j < r.description.length; j++) {
          parts.push(String(r.description[j]));
        }
      } else if (r.description) {
        parts.push(String(r.description));
      }
      var text = parts.join(" ");
      if (!/abuse/i.test(text)) continue;
      var m = text.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
      // A remark can name the same registry artifact the
      // structured fields carry (hm-changed@…); it is no
      // more a desk in free text than in a vCard.
      if (m && !isRegistryArtifactEmail(m[0])) return m[0];
    }
    return null;
  }

  function extractAbuse(obj) {
    if (!obj) return null;
    var ents = obj.entities || [];
    for (var i = 0; i < ents.length; i++) {
      var ent = ents[i];
      var roles = (ent.roles || []).map(function (r) { return String(r).toLowerCase(); });
      if (roles.indexOf("abuse") !== -1) {
        var em = abuseEmailOf(ent.vcardArray);
        if (em) return em;
      }
      var nested = extractAbuse(ent);
      if (nested) return nested;
    }
    return abuseEmailInRemarks(obj);
  }

  function extractOrg(obj) {
    if (!obj) return null;
    (obj.entities || []).forEach(function () {});
    var ents = obj.entities || [];
    for (var i = 0; i < ents.length; i++) {
      var roles = (ents[i].roles || []).map(function (r) { return String(r).toLowerCase(); });
      if (roles.indexOf("registrant") !== -1) {
        var fn = vcardFn(ents[i].vcardArray);
        if (fn) return fn;
      }
    }
    return obj.name || null;
  }

  // Reverse DNS via DNS-over-HTTPS (no raw DNS in a browser).
  function reverseDns(ip) {
    var rev = String(ip).split(".").reverse().join(".") + ".in-addr.arpa";
    return fetchJson("https://dns.google/resolve?name=" +
      encodeURIComponent(rev) + "&type=PTR", 8000).then(function (d) {
        try {
          var ans = d.Answer || [];
          for (var i = 0; i < ans.length; i++) {
            if (ans[i].type === 12 && ans[i].data) {
              return String(ans[i].data).replace(/\.$/, "");
            }
          }
        } catch (e) {}
        return "unknown";
      });
  }

  // v1.0.68: Michael's "no website" tell. A throwaway sending
  // domain often runs NO website at all — no A or AAAA records
  // for the apex or its www host — because it exists only to
  // send mail. Checked over the same dns.google permission the
  // reverse-DNS lookup above already uses; no new permissions.
  // Resolves true ONLY on a confirmed-empty result (every query
  // answered, none carrying any Answer record). Resolves false
  // when any record exists, and null on ANY error or uncertainty
  // (a failed or timed-out query, a SERVFAIL, a malformed
  // reply) — callers assert the tell only on === true and stay
  // silent otherwise. Results are cached per domain.
  var noWebsiteCache = {};
  function dnsAnswerList(name, type) {
    return fetchJson("https://dns.google/resolve?name=" +
      encodeURIComponent(name) + "&type=" + type, 3000)
      .then(function (d) {
        if (!d || typeof d.Status !== "number") return null;
        if (d.Status === 3) return []; // NXDOMAIN: the name is not there
        if (d.Status !== 0) return null; // SERVFAIL etc: no conclusion
        return Array.isArray(d.Answer) ? d.Answer : [];
      })
      .catch(function () { return null; });
  }
  function domainNoWebsite(domain) {
    domain = String(domain || "").toLowerCase().replace(/\.$/, "");
    if (!domain || domain.indexOf(".") === -1) {
      return Promise.resolve(null);
    }
    if (noWebsiteCache[domain]) return noWebsiteCache[domain];
    var jobs = [];
    [domain, "www." + domain].forEach(function (name) {
      ["A", "AAAA"].forEach(function (type) {
        jobs.push(dnsAnswerList(name, type));
      });
    });
    var p = Promise.all(jobs).then(function (rs) {
      for (var i = 0; i < rs.length; i++) {
        if (rs[i] === null) return null; // one unknown poisons the verdict
        if (rs[i].length) return false; // a record exists: it has web DNS
      }
      return true; // every name answered, all empty: no website
    }).catch(function () { return null; });
    noWebsiteCache[domain] = p;
    return p;
  }

  // Public 1.0.72 release (internal build .73): the
  // registrable domains of a domain's MX hosts, over the same
  // dns.google plumbing as the no-website tell (no new
  // permissions). Resolves an array — EMPTY when the domain
  // publishes no MX records — or null on any error or
  // uncertainty: callers treat null as "no MX data" and fall
  // back, never as "publishes no MX". Cached per domain. The
  // one consumer is the spoofed-From determination below:
  // where a domain receives its mail is the sharpest public
  // statement of what its mail infrastructure is.
  var mxCache = {};
  function mxHostDomains(domain) {
    domain = String(domain || "").toLowerCase().replace(/\.$/, "");
    if (!domain || domain.indexOf(".") === -1) {
      return Promise.resolve(null);
    }
    if (mxCache[domain]) return mxCache[domain];
    var p = dnsAnswerList(domain, "MX").then(function (ans) {
      if (ans === null) return null;
      var out = [];
      ans.forEach(function (r) {
        if (r.type !== 15 || !r.data) return;
        var host = String(r.data).trim().split(/\s+/).pop()
          .replace(/\.$/, "").toLowerCase();
        var rg = registrableDomain(host);
        if (rg && out.indexOf(rg) === -1) out.push(rg);
      });
      return out;
    }).catch(function () { return null; });
    mxCache[domain] = p;
    return p;
  }

  // v1.0.97 (the Gmail build's RC04): the RAW MX hostnames for a
  // domain (mxHostDomains above reduces them to registrable
  // domains for the spoof test; the account-provider trace
  // below needs the hostnames themselves — the platform
  // that operates a subdomain's mail, e.g. kopt-mx.
  // xspmail.jp for iris.eonet.ne.jp, is named by them).
  // Same dns.google plumbing, same contract: an array —
  // EMPTY when the domain publishes no MX records — or
  // null on any error or uncertainty. Cached per domain
  // in its own cache (the two readers want different
  // shapes of the same answer).
  var mxHostsCache = {};
  function mxHostsFor(domain) {
    domain = String(domain || "").toLowerCase().replace(/\.$/, "");
    if (!domain || domain.indexOf(".") === -1) {
      return Promise.resolve(null);
    }
    if (mxHostsCache[domain]) return mxHostsCache[domain];
    var p = dnsAnswerList(domain, "MX").then(function (ans) {
      if (ans === null) return null;
      var out = [];
      ans.forEach(function (r) {
        if (r.type !== 15 || !r.data) return;
        var host = String(r.data).trim().split(/\s+/).pop()
          .replace(/\.$/, "").toLowerCase();
        if (host && out.indexOf(host) === -1) out.push(host);
      });
      return out;
    }).catch(function () { return null; });
    mxHostsCache[domain] = p;
    return p;
  }

  // v1.0.99 respin (Michael's Dec 25 2026 catch, the
  // mmmgroup.com specimen): the spoofed-domain notice
  // asserted "publishes no SPF record and no DMARC
  // policy" from Authentication-Results verdicts alone
  // (spf=none / dmarc=none). A verdict is not a DNS
  // fact: SPF grades the envelope domain, and a DMARC
  // pct=0 policy can report none while a record is
  // published. mmmgroup.com publishes both. So the
  // records are now READ from DNS (TXT at the domain
  // and at _dmarc.<domain>) over the same dns.google
  // plumbing, same contract as mxHostsFor: each field
  // is a checked fact or null when the lookup failed
  // or was inconclusive — null never reads as absent.
  // parseAuthRecords is the pure half (answer lists in,
  // verdicts out) so tests pin it without network.
  function txtRecordText(data) {
    // DoH TXT data arrives as quoted character-strings,
    // possibly several: '"v=spf1 ..." "..."'. Join them.
    var chunks = String(data || "").match(/"([^"]*)"/g);
    if (chunks) {
      return chunks.map(function (c) {
        return c.slice(1, -1);
      }).join("");
    }
    return String(data || "").trim();
  }
  function parseAuthRecords(spfAnswers, dmarcAnswers) {
    var out = { spf: null, dmarc: null };
    if (Array.isArray(spfAnswers)) {
      out.spf = spfAnswers.some(function (r) {
        return r && r.type === 16 &&
          /^v=spf1(\s|$)/i.test(txtRecordText(r.data));
      });
    }
    if (Array.isArray(dmarcAnswers)) {
      out.dmarc = false;
      for (var i = 0; i < dmarcAnswers.length; i++) {
        var r = dmarcAnswers[i];
        if (!r || r.type !== 16) continue;
        var rec = txtRecordText(r.data);
        if (!/^v=DMARC1(\s|;|$)/i.test(rec)) continue;
        var tags = {};
        rec.split(";").forEach(function (part) {
          var kv = part.split("=");
          if (kv.length >= 2) {
            tags[kv[0].trim().toLowerCase()] =
              kv.slice(1).join("=").trim();
          }
        });
        var pct = parseInt(tags.pct, 10);
        var rua = null;
        if (tags.rua) {
          var m = String(tags.rua).match(
            /mailto:([^,\s!]+)/i);
          if (m) rua = m[1].toLowerCase();
        }
        out.dmarc = {
          policy: (tags.p || "none").toLowerCase(),
          pct: isNaN(pct) ? 100 : pct,
          rua: rua,
          record: rec
        };
        break;
      }
    }
    return out;
  }
  var authRecordsCache = {};
  function domainAuthRecords(domain) {
    domain = String(domain || "").toLowerCase()
      .replace(/\.$/, "");
    if (!domain || domain.indexOf(".") === -1) {
      return Promise.resolve({ spf: null, dmarc: null });
    }
    if (authRecordsCache[domain]) {
      return authRecordsCache[domain];
    }
    var p = Promise.all([
      dnsAnswerList(domain, "TXT"),
      dnsAnswerList("_dmarc." + domain, "TXT")
    ]).then(function (rs) {
      return parseAuthRecords(rs[0], rs[1]);
    }).catch(function () {
      return { spf: null, dmarc: null };
    });
    authRecordsCache[domain] = p;
    return p;
  }

  // --- v1.0.70: the ACID-style sender-domain trace -------------
  // The RrSG's ACID tool (acidtool.com) splits an abuse report
  // into three lanes — the mail host, the WEBSITE host, and the
  // domain's REGISTRAR — because a fraud operation is three
  // rented services, and the mail complaint only reaches one of
  // them. Michael ran the tool by hand on a real case (the
  // .shop Fifteen, Nov 3 2026) and it found two desks the mail
  // trace had missed entirely: the sites for 13 of the 15
  // domains sat on one hoster's server while the mail came from
  // another, and the registrar's own record named the
  // registrant. So the panel now traces the SENDER DOMAIN the
  // same way, from public data only (DNS-over-HTTPS + RDAP —
  // no dependence on acidtool.com):
  //
  //   lane 2, WEBSITE HOST: the From domain's A record (CNAMEs
  //   followed) -> RDAP of the resolving IP -> the hosting org
  //   and its abuse contact, with a hosting-shaped complaint —
  //   or, when the IP belongs to a form-only host (the same
  //   hyperscaler / OVH detection the mail lane uses), the
  //   form-kit presentation instead of an email.
  //
  //   lane 3, REGISTRAR: the domain's own RDAP record ->
  //   registrar name and abuse contact, the registration date
  //   with its age against the message's arrival (the
  //   fresh-domain tell: registered within 30 days before the
  //   message landed), and the registrant when the record
  //   doesn't redact it — plus a DNS Abuse complaint to the
  //   registrar's abuse desk.
  //
  // The trace runs from the PANEL, after the mail lanes render
  // (traceSenderDomain below) — never inside investigate():
  // the mail pipeline's network behavior is pinned by the
  // v1.0.68 suite (a normal sender must not trigger sender-
  // domain DNS there). It never runs for a whitelisted mailbox
  // provider's domain (a mailbox-provider sender's "website host" is
  // Google and its registrar is a corporate registrar — noise,
  // and the mail lane already says report the account). Every
  // failure resolves to null fields: the panel simply shows
  // nothing new, exactly as it does today.

  // The registrable root of a host/domain (last two labels, or
  // three under a known multi-label suffix) — the same rule
  // lib/demand.js applies, mirrored here because the registrar
  // lane needs it and the two modules load independently.
  // Registries only answer RDAP for the root: asking for a
  // subdomain's record is a 404.
  var MULTI_LABEL_SUFFIXES = [
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au",
    "org.au", "co.nz", "com.br", "com.cn", "com.tw", "co.jp",
    "co.kr", "co.in", "com.mx", "com.sg", "com.hk", "co.za"
  ];

  function registrableDomain(host) {
    var s = String(host == null ? "" : host).toLowerCase().trim();
    var at = s.lastIndexOf("@");
    if (at !== -1) s = s.slice(at + 1);
    s = s.replace(/^www\./, "").replace(/\.+$/, "");
    var labels = s.split(".").filter(function (x) { return !!x; });
    if (labels.length <= 2) return labels.join(".");
    var last2 = labels.slice(-2).join(".");
    if (MULTI_LABEL_SUFFIXES.indexOf(last2) !== -1) {
      return labels.slice(-3).join(".");
    }
    return last2;
  }

  // Pure: pick the usable result out of one DoH Answer list
  // for an A query. Returns {ip} for the first public A
  // record, {cname} when the answer carries only a CNAME,
  // or null when it carries neither. (A recursive resolver
  // usually returns the CNAME *and* the target's A records in
  // one answer — the A wins when both are present.)
  function pickAFromAnswers(answer) {
    if (!Array.isArray(answer)) return null;
    var cname = null;
    for (var i = 0; i < answer.length; i++) {
      var r = answer[i] || {};
      if (r.type === 1 && r.data && !isPrivateIp(String(r.data))) {
        return { ip: String(r.data) };
      }
      if (r.type === 5 && r.data && !cname) {
        cname = String(r.data).replace(/\.$/, "").toLowerCase();
      }
    }
    return cname ? { cname: cname } : null;
  }

  // Resolve a domain's website IP: A record, following CNAMEs
  // (at most 5 hops) via the same dns.google plumbing as the
  // no-website tell. Resolves the IP string, or null when the
  // domain has no usable A record or any lookup errors — the
  // caller stays silent on null, as everywhere else here.
  function websiteIpFor(domain) {
    var start = String(domain || "").toLowerCase().replace(/\.$/, "");
    if (!start || start.indexOf(".") === -1) {
      return Promise.resolve(null);
    }
    var hops = 0;
    function step(name) {
      if (hops++ >= 5) return Promise.resolve(null);
      return dnsAnswerList(name, "A").then(function (ans) {
        if (ans === null) return null; // error: no conclusion
        var pick = pickAFromAnswers(ans);
        if (!pick) return null;
        if (pick.ip) return pick.ip;
        if (pick.cname && pick.cname !== name) return step(pick.cname);
        return null;
      });
    }
    return step(start).catch(function () { return null; });
  }

  // Pure: the website lane's form-lane key, from the website
  // IP's RDAP identity. SAME detection as the mail lane's, in
  // the same order: the hyperscaler flag wins, then the
  // v1.0.27 OVH match on the abuse contact / org. Returns
  // "google" | "aws" | "azure" | "alibaba" | "ovh" | null.
  function websiteFormLane(info) {
    if (!info) return null;
    if (info.hyperscaler) return info.hyperscaler;
    if (/ovh/i.test(String(info.abuse || "") + " " +
        String(info.org || ""))) return "ovh";
    return null;
  }

  // The website host behind a domain: resolving IP, its PTR
  // name, and the RDAP identity (org / abuse contact / cloud
  // flag / form lane). checkedDate stamps when the resolution
  // was observed — the hosting complaint quotes it, because a
  // DNS answer is a fact about the day it was read. Resolves
  // null when the domain has no website IP or the RDAP chain
  // fails outright; an IP whose RDAP fails still resolves,
  // carrying null org/abuse (the panel shows the facts it has).
  function websiteHostFor(domain) {
    var dom = String(domain || "").toLowerCase().replace(/\.$/, "");
    return websiteIpFor(dom).then(function (ip) {
      if (!ip) return null;
      return Promise.all([rdapLookup(ip), reverseDns(ip)])
        .then(function (rs) {
          var rdap = rs[0];
          var info = {
            domain: dom,
            ip: ip,
            host: rs[1] || "unknown",
            org: rdap ? extractOrg(rdap) : null,
            abuse: rdap ? extractAbuse(rdap) : null,
            hyperscaler: rdap ? hyperscalerOf(rdap) : null,
            checkedDate: new Date().toISOString().slice(0, 10)
          };
          info.formLane = websiteFormLane(info);
          return info;
        });
    }).catch(function () { return null; });
  }

  // Domain RDAP (registrar lane): the same bootstrap chain
  // lib/demand.js established for the registration-contact
  // lookup — the IANA bootstrap (data.iana.org/rdap/dns.json,
  // cached for the session) maps the TLD to its registry's
  // RDAP base; when the bootstrap or the registry yields
  // nothing, https://rdap.org/domain/<domain> (which redirects
  // to the authoritative server) is the fallback. Registry
  // RDAP serves CORS *, so the manifest needs the two entry
  // points only — both already permitted. Resolves the parsed
  // JSON or null; never rejects.
  var domainRdapServicesCache = null;
  function loadDomainRdapServices() {
    if (domainRdapServicesCache) {
      return Promise.resolve(domainRdapServicesCache);
    }
    return fetchJson("https://data.iana.org/rdap/dns.json", 8000)
      .then(function (json) {
        domainRdapServicesCache = (json && json.services) || null;
        return domainRdapServicesCache;
      })
      .catch(function () { return null; });
  }
  function domainRdapBaseFor(services, tld) {
    if (!services) return "";
    for (var i = 0; i < services.length; i++) {
      var tlds = services[i][0] || [];
      var urls = services[i][1] || [];
      if (tlds.indexOf(tld) !== -1 && urls.length) {
        return String(urls[0]).replace(/\/?$/, "/");
      }
    }
    return "";
  }
  function fetchDomainRdap(domain) {
    var d = String(domain || "").toLowerCase().replace(/\.$/, "");
    if (!d || d.indexOf(".") === -1) return Promise.resolve(null);
    var fallback = function () {
      return fetchJson("https://rdap.org/domain/" +
        encodeURIComponent(d), 8000);
    };
    return loadDomainRdapServices().then(function (services) {
      var base = domainRdapBaseFor(services, d.split(".").pop());
      if (!base) return fallback();
      return fetchJson(base + "domain/" + encodeURIComponent(d), 8000)
        .then(function (json) { return json || fallback(); });
    }).catch(function () { return null; });
  }

  function vcardOrg(vcardArray) {
    if (!vcardArray || vcardArray.length < 2) return null;
    var props = vcardArray[1] || [];
    for (var i = 0; i < props.length; i++) {
      var item = props[i];
      if (Array.isArray(item) && item.length >= 4 && item[0] === "org") {
        return item[3];
      }
    }
    return null;
  }

  // v1.0.95 (false-WHOIS lane): the registrant's postal
  // address out of a vCard adr property. The jCard adr
  // value is the seven-part structured array [post-office
  // box, extended address, street, locality, region,
  // postal code, country]; registries that publish an
  // unstructured string instead land it whole in the
  // street slot's place. Returns { street, city, region,
  // postal, country } with each part unredacted-screened,
  // or null when no part survives.
  function vcardAdr(vcardArray) {
    if (!vcardArray || vcardArray.length < 2) return null;
    var props = vcardArray[1] || [];
    for (var i = 0; i < props.length; i++) {
      var item = props[i];
      if (Array.isArray(item) && item.length >= 4 && item[0] === "adr") {
        var v = item[3];
        var parts = Array.isArray(v) ? v : [null, null, v];
        var out = {
          street: unredacted(parts[2]),
          city: unredacted(parts[3]),
          region: unredacted(parts[4]),
          postal: unredacted(parts[5]),
          country: unredacted(parts[6])
        };
        if (out.street || out.city || out.region ||
            out.postal || out.country) return out;
        return null;
      }
    }
    return null;
  }

  // v1.0.95 (false-WHOIS lane): the registrant's phone
  // out of a vCard tel property. The jCard value is a
  // string, or an object carrying the number in its text
  // or a tel: URI. Redaction-screened like every other
  // registrant field.
  function vcardTel(vcardArray) {
    if (!vcardArray || vcardArray.length < 2) return null;
    var props = vcardArray[1] || [];
    for (var i = 0; i < props.length; i++) {
      var item = props[i];
      if (Array.isArray(item) && item.length >= 4 && item[0] === "tel") {
        var v = item[3];
        if (v && typeof v === "object") {
          v = v.text || v.uri || v.href || null;
        }
        var s = unredacted(v);
        if (s) return String(s).replace(/^tel:/i, "");
      }
    }
    return null;
  }

  // A vCard value that survives redaction screening: many
  // registries publish the registrant entity with placeholder
  // values ("REDACTED FOR PRIVACY" and friends) instead of
  // omitting it. A redacted value is no value.
  function unredacted(v) {
    var s = String(v == null ? "" : v).trim();
    if (!s || /redact/i.test(s)) return null;
    return s;
  }

  // The abuse email inside an entity's own subtree: the
  // entity itself when it wears the abuse role, else the
  // first abuse-role descendant (extractAbuse's walk).
  function abuseEmailWithin(ent) {
    if (!ent) return null;
    var roles = (ent.roles || []).map(function (r) {
      return String(r).toLowerCase();
    });
    if (roles.indexOf("abuse") !== -1) {
      var em = abuseEmailOf(ent.vcardArray);
      if (em) return em;
    }
    return extractAbuse(ent);
  }

  // Pure: a domain RDAP record -> the registrar block.
  // { registrar, registrarAbuse, registered, registrant } —
  // every field null when the record doesn't publish it.
  // registrarAbuse prefers the abuse contact inside the
  // registrar entity's own subtree; the fallback is the
  // record's first abuse contact anywhere (in a domain
  // record, an abuse entity is the registrar's desk — there
  // is no other abuse role for one to be). registrant is
  // { name, org, email, address, phone } with redacted
  // values screened out, or null when nothing unredacted
  // survives (v1.0.95: address and phone added for the
  // false-WHOIS lane).
  // The registrar entity's IANA Registrar ID — from its
  // publicIds (the entry typed "IANA Registrar ID"),
  // falling back to the entity handle when the handle is
  // the bare number itself (Verisign's shape). A handle
  // with any non-digit in it is a registry-local string,
  // not an IANA ID, and is not trusted as one. Null when
  // the record carries neither.
  function ianaIdOfEntity(ent) {
    if (!ent || typeof ent !== "object") return null;
    var pids = ent.publicIds || [];
    for (var i = 0; i < pids.length; i++) {
      var t = String((pids[i] && pids[i].type) || "")
        .toLowerCase();
      if (t.indexOf("iana") !== -1) {
        var id = parseInt(pids[i] && pids[i].identifier, 10);
        if (id > 0) return id;
      }
    }
    var hd = String(ent.handle == null ? "" : ent.handle);
    if (/^\d+$/.test(hd)) {
      var hid = parseInt(hd, 10);
      if (hid > 0) return hid;
    }
    return null;
  }

  function parseDomainRdap(obj) {
    var out = { registrar: null, registrarAbuse: null,
                registrarIanaId: null,
                registered: null, registrant: null };
    if (!obj || typeof obj !== "object") return out;
    (obj.events || []).forEach(function (ev) {
      var act = String((ev && ev.eventAction) || "").toLowerCase();
      if ((act === "registration" || act === "registered") &&
          ev.eventDate && !out.registered) {
        out.registered = String(ev.eventDate);
      }
    });
    var ents = obj.entities || [];
    for (var i = 0; i < ents.length; i++) {
      var roles = (ents[i].roles || []).map(function (r) {
        return String(r).toLowerCase();
      });
      if (roles.indexOf("registrar") !== -1 && !out.registrar) {
        out.registrar = unredacted(vcardFn(ents[i].vcardArray));
        out.registrarAbuse = abuseEmailWithin(ents[i]);
        out.registrarIanaId = ianaIdOfEntity(ents[i]);
      }
      if (roles.indexOf("registrant") !== -1 && !out.registrant) {
        var rn = unredacted(vcardFn(ents[i].vcardArray));
        var ro = unredacted(vcardOrg(ents[i].vcardArray));
        var re = unredacted(vcardEmail(ents[i].vcardArray));
        // v1.0.95: address + phone join the record for
        // the false-WHOIS lane's checks. A registrant
        // carrying ONLY an address or phone still counts
        // as published data the checks can judge.
        var ra = vcardAdr(ents[i].vcardArray);
        var rt = vcardTel(ents[i].vcardArray);
        if (rn || ro || re || ra || rt) {
          out.registrant = { name: rn, org: ro, email: re,
            address: ra, phone: rt };
        }
      }
    }
    if (!out.registrarAbuse) out.registrarAbuse = extractAbuse(obj);
    return out;
  }

  // The stamp half of one Received header value: the date
  // after the final ";" ("... by mx.example; Sun, 08 Nov
  // 2026 12:49:02 -0500"). "" when the value carries no
  // stamp at all.
  function receivedStampOf(value) {
    var v = String(value || "");
    var i = v.lastIndexOf(";");
    return i === -1 ? "" : v.slice(i + 1).trim();
  }

  // Public 1.0.72 release (internal build .73): the
  // EFFECTIVE message date — the one moment every
  // "received on" line and every freshness computation in
  // this file means (Michael-approved fix, Nov 8 2026).
  //
  // Field autopsy: the July Name form evidence for
  // hzxhqz.com (registered 2025-03-25, ~594 days before
  // the message arrived) carried the YOUNG registrar
  // framing, because the analysis date came straight from
  // the spammer's Date header — "Sun, 4 November 2026
  // 6:33:4 0700", malformed — and Firefox's Date parser
  // rejects that string where Node/V8 accepts it. With no
  // parseable date, domainFreshness returned null (young
  // framing by default) and utcStamp echoed the raw
  // garbage into the "Date/time received (UTC)" line. Two
  // symptoms, one root: trusting the SENDER's Date header
  // as the message's moment.
  //
  // Dec 4 2026, the second lesson, from this port's own
  // sent complaints: a Date header can parse perfectly
  // and still lie — one complaint printed "Date received:
  // Sat, 5 Dec 2026 00:22:36 +0400", a FUTURE date the
  // spammer typed, for a message that actually arrived
  // Fri, 4 Dec 2026 15:23:23 -0500. The Received chain is
  // stamped by servers on the delivery path, not by the
  // sender, so it outranks the header it used to back up.
  //
  // Resolution order:
  //   1. the first parseable Received stamp, in header
  //      order — the topmost Received is the final
  //      delivery hop, so its stamp IS the arrival;
  //   2. the Date header, when this engine can parse it —
  //      returned VERBATIM, so a header-only analysis
  //      (unit fixtures never retain Received stamps)
  //      renders byte-identically to before;
  //   3. with allowNow, the moment of analysis.
  // Without allowNow and with nothing parseable, the raw
  // Date header comes back unchanged: a partial hand-built
  // analysis keeps the legacy rendering, raw echo included.
  function resolveEffectiveDate(dateHeader, stamps, allowNow) {
    var raw = String(dateHeader || "");
    var list = stamps || [];
    for (var i = 0; i < list.length; i++) {
      var s = String(list[i] || "");
      if (s && !isNaN(new Date(s).getTime())) return s;
    }
    if (raw && !isNaN(new Date(raw).getTime())) return raw;
    return allowNow ? new Date().toISOString() : raw;
  }

  // The accessor every date consumer routes through. An
  // analysis that came through analyze() carries its
  // resolved effectiveDate (computed there with the "now"
  // step armed); anything else resolves on the fly from
  // what it carries — the retained Received stamps first,
  // then the Date header — and degrades to the raw
  // header when neither resolves.
  function effectiveDate(a) {
    if (!a) return "";
    if (typeof a.effectiveDate === "string" && a.effectiveDate) {
      return a.effectiveDate;
    }
    return resolveEffectiveDate(a.date, a.receivedStamps, false);
  }

  // Pure: a registration date against the message's arrival.
  // { daysBefore, fresh } — fresh is the tell: registered no
  // more than 30 days before the message arrived (the same
  // day counts). A registration AFTER the arrival (clock
  // games, parked-then-rebuilt records) is never "fresh".
  // Null when either date won't parse.
  function domainFreshness(registered, messageDate) {
    var reg = new Date(String(registered || ""));
    var msg = new Date(String(messageDate || ""));
    if (isNaN(reg.getTime()) || isNaN(msg.getTime())) return null;
    var days = Math.floor((msg.getTime() - reg.getTime()) / 86400000);
    return { daysBefore: days, fresh: days >= 0 && days <= 30 };
  }

  // The evidence tail both new complaints share with the mail
  // complaint: the full headers (signature blocks stripped,
  // capped) or the key-headers fallback, then the defanged
  // body excerpt — same treatment, same caps, same wording as
  // buildComplaint's, so a desk reading two of this addon's
  // reports about one operation sees the same evidence shape.
  function complaintEvidenceTail(L, a, opts) {
    var headerCap = opts.headerCap != null ? opts.headerCap : 8000;
    var bodyCap = opts.bodyCap != null ? opts.bodyCap : 4000;
    // v1.0.97 (the Gmail build's RC04): the Reply-To
    // spoof line rides at the head of the shared
    // evidence tail, so every narrative built on it
    // (hosting, registrar, link, payload host /
    // registrar / platform) states the forgery
    // evidence before the headers.
    var rtLine = replyToSpoofLine(a);
    if (rtLine) { L.push(rtLine); L.push(""); }
    if (a.fullHeaders) {
      var th = evidenceHeaders(a);
      var fh = th.text;
      var truncated = fh.length > headerCap;
      if (truncated) fh = fh.slice(0, headerCap);
      L.push("Full headers (plain text, as received):");
      fh.split("\n").forEach(function (ln) { L.push("  " + ln); });
      if (th.stripped) L.push("  [ARC/DKIM signature blocks omitted — routing and authentication headers are complete]");
      if (truncated) L.push("  [headers truncated at " + headerCap + " characters]");
    if (th.masked) L.push("  [" + MASK_DISCLOSURE_LINE + "]");
      L.push("");
    } else {
      L.push("Key headers as evidence:");
      L.push("  Message-ID: " + (a.messageId || "unknown"));
      if (a.ingressReceived) L.push("  " + ingressLine(a));
      L.push("");
    }
    if (a.bodyText && bodyCap > 0) {
      var bt = maskRecipientSample(defangText(stripBinaryMimeParts(
        String(a.bodyText)).slice(0, bodyCap)), a);
      L.push("Message body (plain text, links defanged so spam filters don't eat this report — read hxxps as https and [.] as .):");
      bt.split("\n").forEach(function (ln) { L.push("  " + ln); });
      L.push("");
    }
  }

  function complaintLinks(L, a) {
    if (a.urls && a.urls.length) {
      L.push("  Links in message (defanged so spam filters don't eat this complaint — read hxxps as https and [.] as .):");
      a.urls.slice(0, 10).forEach(function (u) { L.push("    - " + maskRecipientSample(defangUrl(u), a)); });
    }
  }

  // The WEBSITE HOST complaint: same {to, subject, body} shape
  // as buildComplaint, addressed to the abuse contact of the
  // network the From domain's website resolves to. Its ask is
  // the hosting ask — you host the fraud operation's website;
  // investigate and suspend hosting — and its facts are the
  // domain, the resolving IP, and the day that was checked.
  // Null when there is no website trace, no published abuse
  // contact, or the host is a form-only lane (the panel shows
  // that lane's form kit instead of an email — an emailed
  // complaint there is deflected to the form anyway).
  function buildHostingComplaint(a, opts) {
    opts = opts || {};
    // A suppressed bystander domain (senderDomainBystander
    // / the panel's spoof gate) never gets this letter —
    // the guard lives here so a later rebuild (the panel's
    // front-door origin retarget) cannot resurrect it.
    if (!a || !a.websiteHost || a.spoofDomainSuppressed ||
        senderDomainStoodDown(a)) {
      return null;
    }
    var w = a.websiteHost;
    if (!w.ip || !w.abuse || w.formLane) return null;
    var domain = w.domain || a.senderDomain || "unknown";
    var L = [];
    L.push("Hello Abuse Team,");
    L.push("");
    pushDoNotForward(L);
    L.push("");
    L.push("You host the website for a domain that is running a " +
      "fraud operation. The domain sent me the spam / fraud " +
      "message detailed below, and its website resolves to " +
      "your network:");
    L.push("");
    L.push("  Domain:         " + domain);
    L.push("  Website IP:     " + w.ip +
      (w.org ? " (" + w.org + ")" : "") +
      (w.checkedDate ? " — resolving there when checked on " +
        w.checkedDate : ""));
    L.push("  Claimed sender: " + (a.from || "unknown"));
    L.push("  Subject:        " + (a.subject || "unknown"));
    L.push("  Date received:  " + (effectiveDate(a) || "unknown"));
    complaintLinks(L, a);
    L.push("");
    var prsH = priorReportSection(a.priorReports);
    if (prsH) { L.push(prsH); L.push(""); }
    complaintEvidenceTail(L, a, opts);
    L.push("The sending mail hosts, the registrar, and the " +
      "registry have already been reported for this fraud. " +
      "The website is the piece of the operation still " +
      "standing. Please investigate and suspend hosting for " +
      "this domain. Thank you.");
    // The filing sign-off (the owner's convention; the
    // Dec 4 2026 complaints from this port closed with a
    // bare "Thank you." and no name). Every complaint
    // letter this engine builds signs the same way.
    L.push("");
    L.push("@SeraphSheriff");
    return {
      to: w.abuse,
      subject: "Hosting abuse complaint — fraud site for " +
        domain + " on " + w.ip,
      body: L.join("\n")
    };
  }

  // The REGISTRAR complaint (DNS Abuse): same shape again,
  // addressed to the registrar's abuse desk. Its theme is the
  // domain itself as fraud infrastructure — registered, then
  // put to fraud within days — told with the registration
  // date and the interval, because that interval is the
  // evidence a registrar can act on. That theme is the YOUNG
  // framing: past the 90-day line (see the age-framing note
  // at the intro below) the letter switches to the
  // old-domain framing and an investigate-and-notify ask.
  // Null when the record publishes no registrar abuse contact.
  function buildRegistrarComplaint(a, opts) {
    opts = opts || {};
    if (!a || !a.registrarInfo || !a.registrarInfo.registrarAbuse ||
        a.spoofDomainSuppressed || senderDomainStoodDown(a)) {
      return null;
    }
    var ri = a.registrarInfo;
    var domain = registrableDomain(a.senderDomain || "") ||
      (senderEmail(a.from).match(/@([\w.-]+)/) || [])[1] || "unknown";
    var L = [];
    L.push("Hello Registrar Abuse Team,");
    L.push("");
    pushDoNotForward(L);
    L.push("");
    // Public 1.0.72 release (internal build .73): the AGE
    // FRAMING — Michael's call, Nov 8 2026, the young line
    // drawn at 90 days. A domain registered within 90 days
    // of the message keeps the original letter
    // byte-for-byte: born-for-fraud is the story a
    // registrar can act on, and the interval is the
    // evidence. An OLDER domain gets a different letter
    // AND a different ask: age alone proves nothing
    // about how an old domain came to send fraud (no
    // compromise claim without evidence beyond age —
    // Dec 26 2026), and "suspend this fraud
    // infrastructure" aimed at a decades-old domain (his
    // colorami.com specimen, registered 2000, described by
    // the un-gated text as having gone "from registration
    // to fraud almost immediately" 9,616 days later) is
    // the wrong instrument — the ask becomes investigate
    // and notify the registrant. Exactly 90 is young;
    // 91+ is old. No registration date, or no computable
    // interval: the original text, no age sentence.
    var fr = ri.registered
      ? (ri.freshness || domainFreshness(ri.registered, effectiveDate(a)))
      : null;
    var oldDomain = !!(fr && fr.daysBefore > 90);
    var intro;
    if (oldDomain) {
      intro = "I am reporting fraud sent using a domain " +
        "registered through you.";
      intro += " " + domain + " was registered on " +
        utcStamp(ri.registered);
      intro += " and the fraud message below arrived " +
        fr.daysBefore + " days later.";
      intro += " The domain is long-established and is " +
        "being used to send fraud; please notify the " +
        "registrant and investigate. The headers below " +
        "are the evidence.";
    } else {
      intro = "I am reporting a domain registered through " +
        "you that exists to run fraud.";
      if (ri.registered) {
        intro += " " + domain + " was registered on " +
          utcStamp(ri.registered);
        if (fr && fr.daysBefore === 0) {
          intro += " and the fraud message below arrived the same day";
        } else if (fr && fr.daysBefore === 1) {
          intro += " and the fraud message below arrived 1 day later";
        } else if (fr && fr.daysBefore > 1) {
          intro += " and the fraud message below arrived " +
            fr.daysBefore + " days later";
        }
        intro += " — the domain went from registration to fraud " +
          "almost immediately.";
      }
    }
    L.push(intro);
    L.push("");
    L.push("  Domain:         " + domain);
    if (ri.registrar) L.push("  Registrar:      " + ri.registrar);
    if (ri.registered) {
      L.push("  Registered:     " + utcStamp(ri.registered));
    }
    L.push("  Claimed sender: " + (a.from || "unknown"));
    L.push("  Subject:        " + (a.subject || "unknown"));
    L.push("  Date received:  " + (effectiveDate(a) || "unknown"));
    complaintLinks(L, a);
    L.push("");
    var prsR = priorReportSection(a.priorReports);
    if (prsR) { L.push(prsR); L.push(""); }
    complaintEvidenceTail(L, a, opts);
    if (oldDomain) {
      L.push("Please investigate, notify the registrant " +
        "that their domain is being used to send fraud, " +
        "and take appropriate action. Thank you.");
    } else {
      L.push("Spam used as a delivery mechanism for fraud and " +
        "phishing is DNS Abuse under ICANN's definition, and " +
        "this domain is fraud infrastructure, not a legitimate " +
        "registration. Please investigate and suspend the " +
        "domain. Thank you.");
    }
    L.push("");
    L.push("@SeraphSheriff");
    return {
      to: ri.registrarAbuse,
      subject: "DNS abuse report — " + domain +
        (oldDomain ? "" : " (fraud infrastructure)"),
      body: L.join("\n")
    };
  }

  // The website lane's form-kit evidence block: the same
  // skeleton as buildFormEvidence (summary, labeled facts,
  // full headers) with website-truthful wording — the form
  // lanes' mail-shaped slices claim the message was SENT from
  // the report's IP, which is false for a website address, so
  // this lane's block says what is actually true: the domain
  // that sent the message is HOSTED there. Used when the
  // website IP belongs to a form-only host; the panel pairs
  // it with that host's own form (label/URL from the shared
  // hint table). Null when there is no website trace.
  function buildHostingFormEvidence(a, opts) {
    opts = opts || {};
    var headerCap = opts.headerCap != null ? opts.headerCap : 8000;
    if (!a || !a.websiteHost || !a.websiteHost.ip ||
        senderDomainStoodDown(a)) return null;
    var w = a.websiteHost;
    var domain = w.domain || a.senderDomain || "unknown";
    var L = [];
    L.push("The website for " + domain + " — the domain that " +
      "sent the spam / fraud message below — is hosted on " +
      "your network. The domain resolves to IP address " +
      w.ip + (w.org ? " (registered to " + w.org + ")" : "") +
      (w.checkedDate ? ", checked on " + w.checkedDate : "") +
      ". Please investigate and suspend hosting for this " +
      "domain. The message details and full headers follow " +
      "as evidence.");
    L.push("");
    L.push("Website: " + domain);
    L.push("Website IP: " + w.ip);
    if (w.checkedDate) L.push("Resolving there when checked: " + w.checkedDate);
    L.push("From: " + (a.from || "unknown"));
    L.push("Subject: " + (a.subject || "unknown"));
    L.push("Date/time received (UTC): " + utcStamp(effectiveDate(a)));
    if (a.ingressReceived) L.push("Received: " + ingressLine(a));
    if (a.urls && a.urls.length) {
      L.push("Links in message (defanged — read hxxps as https and [.] as .):");
      a.urls.slice(0, 10).forEach(function (u) { L.push("  - " + defangUrl(u)); });
    }
    L.push("");
    if (a.fullHeaders) {
      var th = evidenceHeaders(a);
      var fh = th.text;
      var truncated = fh.length > headerCap;
      if (truncated) fh = fh.slice(0, headerCap);
      L.push("Full headers (plain text, as received):");
      fh.split("\n").forEach(function (ln) { L.push(ln); });
      if (th.stripped) L.push("[ARC/DKIM signature blocks omitted — routing and authentication headers are complete]");
      if (truncated) L.push("[headers truncated at " + headerCap + " characters]");
    if (th.masked) L.push("[" + MASK_DISCLOSURE_LINE + "]");
    } else if (a.ingressReceived) {
      L.push("Key headers as evidence:");
      L.push("  Message-ID: " + (a.messageId || "unknown"));
      L.push("  Received: " + ingressLine(a));
    }
    return L.join("\n");
  }

  // --- Public 1.0.72 release (internal build .73): the July
  // Name registrar form kit (Michael's call, Nov 8 2026) ---
  // July Name Limited is a registrar-side DEFLECTOR: its own
  // auto-reply (Nov 8 2026, answering a registrar complaint
  // this addon drafted) states the abuse address "is no
  // longer designated" for abuse complaints and every report
  // must go through its web form instead. Per Michael's
  // Oct 28 2026 deflector rule — a lane that says "ready to
  // send" and then "this desk won't act" contradicts itself —
  // the registrar lane for a July Name domain is the FORM KIT
  // (evidence box + form button), exactly as deflector hosts
  // already get. Detection: the RDAP registrar name, with the
  // abuse contact's domain as the secondary signal. Every
  // other registrar keeps the email lane untouched.
  var JULYNAME_FORM_URL = "https://www.juyu.com/jubao_sy.htm";
  // v1.0.73 (queued-wanshang-form-only-registrar.md):
  // Wanshang Technology is the second form-only registrar
  // desk. Its published abuse address (abuse@kh86.cn)
  // autoresponds (Nov 20 2026, answering Michael's
  // jiuzhicui.com complaint) that the mailbox "will no
  // longer be used to receive complaints about domain name
  // misuse" — every report goes through its platform
  // instead. Michael filed there by hand on Nov 21 2026
  // (complaint WSABUSE-202611212348-8027): the form is in
  // Chinese, gates on an emailed 6-digit verification code,
  // caps the description at 2,000 characters, and its
  // abuse-URL field rejects URLs on any domain but the
  // complained one. Detection mirrors July Name's: the
  // RDAP registrar name, with the abuse contact's domain
  // as the secondary signal (the field case's RDAP name
  // was a sister company — Vantage of Convergence
  // (Chengdu) — while the abuse desk was kh86.cn's).
  // v1.0.82: the lane links the form itself, not the
  // platform homepage — Michael, walking zy live on
  // Nov 24 2026: "why make user click complaint.. just
  // go to the correct url". submit.php is the complaint
  // form's own address on this service (his live
  // session's URL), and Wanshang's desk gets the same
  // deep link on the same reasoning.
  var WANSHANG_FORM_URL = "https://ws.nameabuse.net/submit.php";
  // v1.0.74 (queued-newfold-form-lane.md, queued-brandfocus-
  // form-lane.md, queued-enom-form-lane.md, queued-godaddy-
  // form-lane.md — Michael's calls, Nov 23 2026): FOUR more
  // form-only registrar desks, each proven by the reply to a
  // real emailed complaint of Michael's that same morning:
  // Newfold Digital (Web.com / Network Solutions) — its
  // abuse-whois@newfold.com autoresponder says do not reply
  // and directs ALL abuse reports to https://newfold.com/
  // abuse; BrandFocus (brandfocus.cn) — its auto-reply says
  // the mailbox "will no longer accept domain name abuse
  // complaints" and points at https://zy.nameabuse.net/,
  // the same outsourced abuse platform as Wanshang's under
  // a per-registrar subdomain (ws = Wanshang, zy =
  // BrandFocus — the mapping lives in these lane entries,
  // one URL per registrar, never a shared hard-code); eNom
  // (a Tucows registrar) — the email is acknowledged, but
  // Compliance-team handling requires its form; and GoDaddy
  // — abuse@godaddy.com auto-replies that the mailbox "is
  // not monitored" and a report MUST go through its form
  // (which also names an API lane for bulk reporters).
  // Detection mirrors the two shipped lanes: the RDAP
  // registrar name, with the abuse contact's domain as the
  // secondary signal. None of the four forms had been
  // walked end-to-end yet, so no descriptionCap is claimed
  // for them — buildRegistrarShortEvidence's own 1,000-
  // character default governs their kits until a live
  // filing proves a real cap, and their panel guides are
  // marked provisional (see content.js). (v1.0.77:
  // GoDaddy's form HAS since been walked — see its URL
  // note below; the walk showed no description cap, so
  // the default still governs its kit, and only the other
  // three guides remain provisional.) (v1.0.81:
  // BrandFocus's platform HAS since been walked —
  // Michael's Nov 21 2026 Wanshang filing went through
  // the same nameabuse service (ws.nameabuse.net; zy is
  // that service under this registrar's own subdomain),
  // and Michael read zy.nameabuse.net's own pages live
  // on Nov 24 2026. The platform's facts are known: an
  // emailed verification code with a 5-minute window, a
  // 2,000-character description cap, an abuse-URL field
  // that rejects URLs on any domain but the complained
  // one, a complaint number tracked on its Track
  // Complaint page, and a Scope of Review that classes
  // general spam as Non-DNS Abuse referred to 12321 /
  // the relevant authority. Its lane below therefore
  // claims descriptionCap: 2000 with the cap closing
  // (Wanshang's shape), and its panel guide is walked,
  // not provisional. Newfold and eNom remain
  // provisional.) Their
  // shortClosing is the headers-trimmed line: none of the
  // four forms is known to take a screenshot, so the July
  // Name screenshot closing must not be promised here.
  var NEWFOLD_FORM_URL = "https://newfold.com/abuse";
  // v1.0.82: deep link, like Wanshang's above — the
  // complaint form itself (submit.php, from Michael's
  // live Nov 24 2026 session), not the platform
  // homepage the v1.0.74 lane opened.
  var BRANDFOCUS_FORM_URL = "https://zy.nameabuse.net/submit.php";
  var ENOM_FORM_URL = "https://www.enom.com/help/AbusePolicy.aspx";
  // v1.0.77: GoDaddy's form has now been WALKED (Michael's
  // live walk, Nov 23 2026). The v1.0.74 lane landed on
  // abuseform.com — a category page (Phishing / Malware /
  // CSAM / IP / UK-EU / Public Safety) that makes the
  // reporter pick a door before seeing a single field.
  // The phishing report itself lives one step past it, on
  // GoDaddy's legal portal, and the lane now links
  // straight there; the lane entry below carries the
  // walked field guide (fieldsIntro + fields, the
  // hyperscaler kits' shape). The other three v1.0.74
  // desks stay provisional, as their comment above says.
  var GODADDY_FORM_URL =
    "https://legalportal.godaddy.com/abuse/phishing";
  // v1.0.80: ONE more desk joins the registrar lanes —
  // Alibaba Cloud Computing Ltd. d/b/a HiChina. Unlike
  // the desks above it is NOT form-only: Alibaba's own
  // documentation ("Reporting infringement and domain
  // name abuse") lists its abuse email,
  // DomainAbuse@service.aliyun.com, as a reporting method,
  // and the desk answered Michael's live fkjigh.com
  // complaint the same morning it was sent (Nov 24 2026)
  // — but the reply closed by directing reports to the
  // Alibaba Cloud Reporting Center, the same
  // form-preference deflection the other lanes exist for.
  // So this lane carries emailStays: the panel renders
  // the form kit as the front door AND keeps the
  // registrar email complaint below it — the AWS
  // two-door shape, on the registrar lane. Detection
  // mirrors the shipped lanes: the RDAP registrar name,
  // with the abuse contact's domain (aliyun.com) as the
  // secondary signal. The Reporting Center is a
  // script-driven page that has not been walked
  // end-to-end, so no descriptionCap is claimed — the
  // builder's own 1,000-character default governs the
  // kit, and the panel guide is marked provisional.
  var ALIBABA_FORM_URL = "https://www.alibabacloud.com/report";
  var FORM_LANE_SHORT_CLOSING = "The full message headers " +
    "are trimmed from this text to keep it paste-ready; " +
    "the complete original message is retained by the " +
    "reporter.";
  // 1.0.94 (port of the original extension's 1.0.89-RC01 lane):
  // Porkbun takes no abuse reports by email — its Dec 7
  // 2026 deflection (via Help Scout) killed the email
  // desk and pointed everything at its reporting
  // portal, run by CleanDNS at abuse.cleandns.space.
  // The form is a script-rendered, progressive-
  // disclosure page behind reCAPTCHA, walked live by
  // Michael on Dec 7 2026 (porkbun-form-map.md). The
  // lane carries the walked per-field steps AND an
  // on-form guide: reportfill.js walks the phishing
  // form (fill what may be filled as each section
  // opens, click Continue to advance, verify every
  // fill from the live page, never fill the reporter's
  // email box, never submit), and the guide attaches
  // the original message as the form's required
  // evidence file itself. The kit's button stashes the
  // lane's slices for the guide before it opens the
  // form.
  var PORKBUN_FORM_URL =
    "https://abuse.cleandns.space/porkbun/phishing";
  function registrarFormLane(a) {
    if (senderDomainStoodDown(a)) return null;
    return registrarFormLaneFor(a && a.registrarInfo);
  }

  // v1.0.95: the scoped core — the same detection against
  // an explicit registrar record (a payload domain's,
  // below), so a form-only registrar gets its form lane
  // whichever domain of the operation it registered.
  function registrarFormLaneFor(ri) {
    if (!ri) return null;
    var name = String(ri.registrar || "").toLowerCase();
    var abuse = String(ri.registrarAbuse || "").toLowerCase();
    if (name.indexOf("wanshang") !== -1 ||
        /(^|@|\.)kh86\.cn$/.test(abuse)) {
      return { label: "Wanshang", registrar: "Wanshang Technology",
        url: WANSHANG_FORM_URL, linkText: "ws.nameabuse.net/submit.php",
        descriptionCap: 2000, kit: "wanshang",
        shortClosing: "The full message headers are trimmed " +
          "from this text to fit the form's description " +
          "limit; the complete original message is retained " +
          "by the reporter." };
    }
    if (name.indexOf("newfold") !== -1 ||
        name.indexOf("network solutions") !== -1 ||
        name.indexOf("web.com") !== -1 ||
        /(^|@|\.)newfold\.com$/.test(abuse) ||
        /(^|@|\.)web\.com$/.test(abuse)) {
      return { label: "Newfold", registrar: "Newfold Digital",
        url: NEWFOLD_FORM_URL, linkText: "newfold.com/abuse",
        kit: "newfold", shortClosing: FORM_LANE_SHORT_CLOSING };
    }
    if (name.indexOf("brandfocus") !== -1 ||
        /(^|@|\.)brandfocus\.cn$/.test(abuse)) {
      return { label: "BrandFocus", registrar: "BrandFocus",
        url: BRANDFOCUS_FORM_URL, linkText: "zy.nameabuse.net/submit.php",
        descriptionCap: 2000, kit: "brandfocus",
        shortClosing: "The full message headers are trimmed " +
          "from this text to fit the form's description " +
          "limit; the complete original message is retained " +
          "by the reporter." };
    }
    if (name.indexOf("enom") !== -1 ||
        /(^|@|\.)enom\.com$/.test(abuse)) {
      return { label: "eNom", registrar: "eNom",
        url: ENOM_FORM_URL,
        linkText: "www.enom.com/help/AbusePolicy.aspx",
        kit: "enom", shortClosing: FORM_LANE_SHORT_CLOSING };
    }
    if (name.indexOf("godaddy") !== -1 ||
        /(^|@|\.)godaddy\.com$/.test(abuse)) {
      return { label: "GoDaddy", registrar: "GoDaddy",
        url: GODADDY_FORM_URL,
        linkText: "legalportal.godaddy.com/abuse/phishing",
        kit: "godaddy", shortClosing: FORM_LANE_SHORT_CLOSING,
        // v1.0.77: the walked per-field steps (Michael's
        // live walk of the real form, Nov 23 2026) — the
        // hyperscaler kits' fieldsIntro + fields shape,
        // rendered by content.js under the kit's button.
        // The form's boxes, in the form's own order; the
        // two the form requires carry its red asterisk's
        // weight in their help. Copy slices come from
        // buildFormFieldEvidence: "brand" is the From
        // display name (the same source reportfill's FTC
        // claimed-company fill uses), "urls" the message's
        // links one per line, "registrarDescription" the
        // kit's own short evidence.
        // v1.0.78: the kit's button now opens the form
        // through the auto-fill flow — reportfill.js fills
        // these boxes on the form page — so the intro says
        // so, and the email step explains where the filler
        // gets the address (the user's saved details) now
        // that "yours to fill in" is only half the story.
        // The steps stay verbatim as the by-hand fallback.
        fieldsIntro: "The form's boxes, in the form's " +
          "own order. Two are required \u2014 it marks " +
          "them with a red asterisk \u2014 and both carry " +
          "a prepared copy below. The button above opens " +
          "the form and Spam Avenger fills these boxes " +
          "in for you; these steps stay here as the " +
          "by-hand fallback. Your email address carries " +
          "no copy \u2014 if you saved your details for " +
          "the data-deletion letters, the filler uses " +
          "that address; otherwise it is yours to fill " +
          "in.",
        fields: [
          { box: "Your Email Address",
            help: "The address you report under \u2014 " +
              "it is where GoDaddy sends word about the " +
              "report. No copy to paste here: if you " +
              "saved your details for Spam Avenger's " +
              "data-deletion letters, the filler puts " +
              "that email in when the form opens; " +
              "otherwise the box is yours to fill in.",
            copy: null },
          { box: "Company or Brand Being Impersonated",
            help: "A required field. This copy is the " +
              "name the message claimed to be \u2014 the " +
              "sender's display name, which on an " +
              "impersonation spam is the impersonated " +
              "brand. If the message claimed no name, " +
              "this step does not appear and the box is " +
              "yours to fill from the message.",
            copy: "brand" },
          { box: "URL, Website, or Domain",
            help: "A required field \u2014 the form " +
              "takes one address per line, or several " +
              "separated with commas. This copy is the " +
              "message's links, one per line, " +
              "un-defanged exactly as they appeared; " +
              "the reported domain can ride on its own " +
              "line too.",
            copy: "urls" },
          { box: "Was this viewed from a mobile device?",
            help: "A checkbox about viewing the " +
              "phishing content itself. This report " +
              "comes from an email in your mailbox " +
              "\u2014 leave the box alone.",
            copy: null },
          { box: "What country did you view this " +
              "content from?",
            help: "A dropdown that starts at N/A. " +
              "Leave it there unless you want to name " +
              "the country you were in when the message " +
              "reached you.",
            copy: null },
          { box: "Description of Issue",
            help: "What happened, in the registrar " +
              "frame: the domain was registered through " +
              "GoDaddy, and the message it sent is the " +
              "evidence. This copy is the kit's report " +
              "text \u2014 the same text as the box " +
              "above: the domain, the sender, the " +
              "subject, the sending IP and the link.",
            copy: "registrarDescription" } ] };
    }
    if (name.indexOf("alibaba") !== -1 ||
        name.indexOf("hichina") !== -1 ||
        /(^|@|\.)aliyun\.com$/.test(abuse)) {
      return { label: "Alibaba Cloud",
        registrar: "Alibaba Cloud Computing Ltd. d/b/a HiChina",
        url: ALIBABA_FORM_URL,
        linkText: "www.alibabacloud.com/report",
        kit: "alibaba", shortClosing: FORM_LANE_SHORT_CLOSING,
        emailStays: true };
    }
    if (name.indexOf("porkbun") !== -1 ||
        /(^|@|\.)porkbun\.com$/.test(abuse)) {
      return { label: "Porkbun", registrar: "Porkbun LLC",
        url: PORKBUN_FORM_URL,
        linkText: "abuse.cleandns.space/porkbun/phishing",
        kit: "porkbun", shortClosing: FORM_LANE_SHORT_CLOSING,
        // The walked per-field steps (Michael's live walk
        // of the portal's phishing form, Dec 7 2026) —
        // the GoDaddy shape: the form's boxes in the
        // form's own order, each with its prepared copy
        // slice where the form takes a paste. Three boxes
        // carry no copy: the email (the reporter's own,
        // per the never-fill rule), the date (the form
        // pre-fills it with today), and the evidence (a
        // file upload — its step is the instruction
        // itself). Copy slices come from
        // buildFormFieldEvidence: "payloadUrl" is the
        // message's primary link, "brand" the claimed
        // company, "registrarDescription" the kit's own
        // short evidence, "logs" the headers, "body" the
        // body text.
        fieldsIntro: "The form\u2019s boxes, in the " +
          "form\u2019s own order. It reveals one section " +
          "at a time \u2014 fill the section in front of " +
          "you and click Continue to open the next, and " +
          "the buttons stay greyed out until that " +
          "section\u2019s required boxes are filled. " +
          "Boxes marked * are required. The button " +
          "above copies the report text and opens the " +
          "form, and Spam Avenger\u2019s guide on the " +
          "form page fills these boxes in for you as " +
          "each section opens; each box\u2019s prepared " +
          "copy stays in its step below, with its own " +
          "Copy button, as the by-hand fallback. This " +
          "guide covers the phishing form; for another " +
          "kind of abuse the portal\u2019s front page " +
          "(abuse.cleandns.space/porkbun) offers the " +
          "other report types, on forms of their own.",
        fields: [
          { box: "Your Email Address",
            help: "A required field \u2014 the address " +
              "this report is filed under. The report\u2019s " +
              "status check, on the same portal, asks " +
              "for this address and the report ID " +
              "together. No copy to paste here: the " +
              "address is yours to fill in.",
            copy: null },
          { box: "Offending URL",
            help: "A required field \u2014 the form\u2019s " +
              "own words: \u201CEnter the complete URL " +
              "hosting the abusive content.\u201D This " +
              "copy is the link the message sends its " +
              "readers to, un-defanged exactly as it " +
              "appeared. If the message carried no link, " +
              "this step does not appear and the box is " +
              "yours to fill from the message.",
            copy: "payloadUrl" },
          { box: "Date of Abuse",
            help: "A required field, and the form " +
              "fills it in for you \u2014 it opens on " +
              "today\u2019s date. If the message reached " +
              "you on an earlier day, change it to that " +
              "day: the form asks when the abusive " +
              "content was found.",
            copy: null },
          { box: "Description of the Abusive Activity",
            help: "A required field. This copy is the " +
              "kit\u2019s report text \u2014 the same text " +
              "as the box above: the domain, the sender, " +
              "the subject, the sending IP and the link, " +
              "in the registrar frame.",
            copy: "registrarDescription" },
          { box: "Brand or Company Being Imitated",
            help: "A required field \u2014 the form " +
              "heads this section \u201CSpecific Phishing " +
              "Details\u201D. This copy is the name the " +
              "message claimed to be \u2014 the sender\u2019s " +
              "display name, which on an impersonation " +
              "spam is the impersonated brand. If the " +
              "message claimed no name, this step does " +
              "not appear and the box is yours to fill " +
              "from the message.",
            copy: "brand" },
          { box: "Email Message Headers",
            help: "Optional \u2014 the form\u2019s own " +
              "words: \u201CIf you received a phishing " +
              "email and can find the message headers, " +
              "paste them here.\u201D This copy is the " +
              "message\u2019s headers, as received.",
            copy: "logs" },
          { box: "Email Message Body",
            help: "Optional \u2014 the message\u2019s body " +
              "text, with its links defanged (read " +
              "hxxps as https and [.] as .) so nothing " +
              "in the paste is live. If the message had " +
              "no readable body, this step does not " +
              "appear.",
            copy: "body" },
          { box: "Evidence of the Abusive Activity",
            help: "A required UPLOAD \u2014 the form " +
              "will not submit without a file attached, " +
              "and there is nothing to paste here. The " +
              "guide on the form attaches the full " +
              "original message for you; by hand, attach " +
              "it saved as a plain text (.txt) file, " +
              "headers included: in Thunderbird, select " +
              "the message, then File \u2192 Save As " +
              "\u2192 File, and rename the saved " +
              "file\u2019s ending from .eml to .txt. " +
              "(The form\u2019s own help asks for " +
              "screenshots; a .txt of the full original " +
              "message was accepted on the Dec 7 2026 " +
              "filing.)",
            copy: null } ] };
    }
    if (name.indexOf("july name") === -1 &&
        !/(^|@|\.)julyname\.com$/.test(abuse)) {
      return null;
    }
    // descriptionCap is a PER-HOST parameter (Michael's
    // steer, Nov 8 2026): July Name's description field
    // rejects anything over 1,000 characters, so this
    // lane's kit evidence is the short form
    // (buildRegistrarShortEvidence reads the cap here).
    // The next deflector registrar that needs a kit sets
    // its own cap on its own lane entry — configuration,
    // not surgery.
    return { label: "July Name", registrar: "July Name Limited",
      url: JULYNAME_FORM_URL, linkText: "www.juyu.com/jubao_sy.htm",
      descriptionCap: 1000, kit: "julyname" };
  }

  // The registrar form kit's evidence block: the same
  // skeleton as buildHostingFormEvidence (a one-paragraph
  // summary, labeled facts, full headers) with
  // registrar-truthful wording — the report is about the
  // DOMAIN itself (registered through this registrar, then
  // put to fraud), not about the network the message was
  // sent from. Null when there is no registrar record.
  function buildRegistrarFormEvidence(a, opts) {
    opts = opts || {};
    var headerCap = opts.headerCap != null ? opts.headerCap : 8000;
    if (!a || !a.registrarInfo ||
        senderDomainStoodDown(a)) return null;
    var ri = a.registrarInfo;
    var domain = registrableDomain(a.senderDomain || "") ||
      (senderEmail(a.from).match(/@([\w.-]+)/) || [])[1] || "unknown";
    var L = [];
    // The same AGE FRAMING as buildRegistrarComplaint
    // (Michael's 90-day line, Nov 8 2026 — see the note
    // there): young or undated domains keep the original
    // text byte-for-byte, suspend ask included; an old
    // domain is reported neutrally (long-established,
    // being used to send fraud — no compromise claim
    // on age alone) and the ask is investigate-and-notify.
    var fr = ri.registered
      ? (ri.freshness || domainFreshness(ri.registered, effectiveDate(a)))
      : null;
    var oldDomain = !!(fr && fr.daysBefore > 90);
    var intro;
    if (oldDomain) {
      intro = "I am reporting fraud sent using a domain " +
        "registered through you.";
      intro += " " + domain + " was registered on " +
        utcStamp(ri.registered) +
        " and the fraud message below arrived " +
        fr.daysBefore + " days later.";
      intro += " The domain is long-established and is " +
        "being used to send fraud; please notify the " +
        "registrant and investigate. The headers below " +
        "are the evidence.";
      L.push(intro + " The message it sent is detailed " +
        "below. Please investigate, notify the registrant " +
        "that their domain is being used to send fraud, and " +
        "take appropriate action.");
    } else {
      intro = "I am reporting a domain registered through " +
        "you that exists to run fraud.";
      if (ri.registered) {
        intro += " " + domain + " was registered on " +
          utcStamp(ri.registered) + ".";
      }
      L.push(intro + " The message it sent is detailed below; " +
        "please investigate and suspend the domain.");
    }
    L.push("");
    L.push("Domain: " + domain);
    if (ri.registrar) L.push("Registrar: " + ri.registrar);
    if (ri.registered) {
      L.push("Registered: " + utcStamp(ri.registered));
    }
    L.push("From: " + (a.from || "unknown"));
    L.push("Subject: " + (a.subject || "unknown"));
    L.push("Date/time received (UTC): " + utcStamp(effectiveDate(a)));
    if (a.ip) L.push("Sending IP: " + a.ip);
    if (a.ingressReceived) L.push("Received: " + ingressLine(a));
    if (a.urls && a.urls.length) {
      L.push("Links in message (defanged — read hxxps as https and [.] as .):");
      a.urls.slice(0, 10).forEach(function (u) { L.push("  - " + defangUrl(u)); });
    }
    L.push("");
    if (a.fullHeaders) {
      var th = evidenceHeaders(a);
      var fh = th.text;
      var truncated = fh.length > headerCap;
      if (truncated) fh = fh.slice(0, headerCap);
      L.push("Full headers (plain text, as received):");
      fh.split("\n").forEach(function (ln) { L.push(ln); });
      if (th.stripped) L.push("[ARC/DKIM signature blocks omitted — routing and authentication headers are complete]");
      if (truncated) L.push("[headers truncated at " + headerCap + " characters]");
    if (th.masked) L.push("[" + MASK_DISCLOSURE_LINE + "]");
    } else if (a.ingressReceived) {
      L.push("Key headers as evidence:");
      L.push("  Message-ID: " + (a.messageId || "unknown"));
      L.push("  Received: " + ingressLine(a));
    }
    return L.join("\n");
  }

  // The July Name kit's SHORT-FORM evidence (the rework
  // after Michael's live walk of the form, Nov 8 2026 —
  // a real report went through, case JY202611090000004):
  // the registrar's description field rejects anything
  // over its cap, so the full evidence above (headers
  // and all) can NEVER be pasted into it. For this lane
  // the panel shows, and the button copies, a description
  // built to fit the cap instead. The cap is the lane's
  // own per-host parameter (registrarFormLane's
  // descriptionCap; opts.cap overrides it) — July Name's
  // is 1,000 characters. Every other form kit keeps the
  // full evidence: their forms take it.
  //
  // Same facts, same AGE FRAMING as
  // buildRegistrarFormEvidence, compressed in the desk's
  // priority order: framing intro; Domain; Registrar;
  // Registered; From; Subject; Sending IP with the SPF
  // verdict when the message carries one; the primary
  // payload link in REAL https form — it goes to an
  // abuse desk, matching the submission the registrar
  // accepted, so unlike the email lanes it is NOT
  // defanged here; and a closing line sending the reader
  // to the attached screenshot for the full headers (the
  // form requires a screenshot, so that is where the
  // headers ride). The cap is guaranteed by
  // construction: an over-cap assembly sheds length
  // gracefully — the subject first, then the link
  // display — and is hard-sliced only as a last resort.
  // Null when there is no registrar record or the
  // registrar has no form lane.
  function buildRegistrarShortEvidence(a, opts) {
    opts = opts || {};
    if (!a || !a.registrarInfo ||
        senderDomainStoodDown(a)) return null;
    var lane = registrarFormLane(a);
    if (!lane) return null;
    var cap = opts.cap != null ? opts.cap : lane.descriptionCap;
    if (cap == null) cap = 1000;
    var ri = a.registrarInfo;
    var domain = registrableDomain(a.senderDomain || "") ||
      (senderEmail(a.from).match(/@([\w.-]+)/) || [])[1] || "unknown";
    // The same AGE FRAMING as buildRegistrarFormEvidence
    // (Michael's 90-day line, Nov 8 2026): young keeps the
    // exists-to-run-fraud text and the suspension ask; an
    // old domain is reported neutrally (no compromise
    // claim on age alone) with an investigate-and-notify ask.
    var fr = ri.registered
      ? (ri.freshness || domainFreshness(ri.registered, effectiveDate(a)))
      : null;
    var oldDomain = !!(fr && fr.daysBefore > 90);
    var intro;
    if (oldDomain) {
      intro = "I am reporting fraud sent using a domain " +
        "registered through you.";
      intro += " " + domain + " was registered on " +
        utcStamp(ri.registered) +
        " and the fraud message below arrived " +
        fr.daysBefore + " days later.";
      intro += " The domain is long-established and is " +
        "being used to send fraud.";
      intro += " Please investigate, notify the registrant " +
        "that their domain is being used to send fraud, and " +
        "take appropriate action.";
    } else {
      intro = "I am reporting a domain registered through " +
        "you that exists to run fraud.";
      if (ri.registered) {
        intro += " " + domain + " was registered on " +
          utcStamp(ri.registered) + ".";
      }
      intro += " The message it sent is detailed below; " +
        "please investigate and suspend the domain.";
    }
    // v1.0.73: the closing line is the lane's own when it
    // carries one (Wanshang's form takes no screenshot —
    // its closing says where the headers live instead).
    // July Name's screenshot line stays the default.
    var closing = lane.shortClosing ||
      "The full message headers are in the " +
      "screenshot attached to this report.";
    var curSubject = a.subject ? String(a.subject) : "unknown";
    var curLink = primaryLink(a);
    function assemble() {
      var L = [intro, ""];
      L.push("Domain: " + domain);
      if (ri.registrar) L.push("Registrar: " + ri.registrar);
      if (ri.registered) {
        L.push("Registered: " + utcStamp(ri.registered));
      }
      L.push("From: " + (a.from || "unknown"));
      if (curSubject != null) L.push("Subject: " + curSubject);
      if (a.ip) {
        var ipLine = "Sending IP: " + a.ip;
        var spf = a.authResults && a.authResults.spf;
        if (spf) ipLine += " (SPF " + spf + ")";
        L.push(ipLine);
      }
      if (curLink) L.push("Link: " + curLink);
      L.push("");
      L.push(closing);
      return L.join("\n");
    }
    var out = assemble();
    if (out.length > cap && curSubject) {
      // The subject sheds length first: it gives up
      // exactly the overflow and keeps an ellipsis to
      // show the cut; it is dropped whole only when even
      // an ellipsized stub cannot fit.
      var over = out.length - cap;
      curSubject = curSubject.length > over + 1
        ? curSubject.slice(0, curSubject.length - over - 1) +
          "\u2026"
        : null;
      out = assemble();
    }
    if (out.length > cap && curLink) {
      // Then the link display: trimmed to fit, and in
      // the extreme down to the bare scheme + host.
      var over2 = out.length - cap;
      if (curLink.length > over2 + 1) {
        curLink = curLink.slice(0, curLink.length - over2 - 1) +
          "\u2026";
      } else {
        var hm = curLink.match(/^https?:\/\/[^/?#]+/i);
        curLink = hm ? hm[0] : null;
      }
      out = assemble();
    }
    if (out.length > cap) out = out.slice(0, cap);
    return out;
  }

  // ---- ICANN escalation (v1.0.73, queued-icann-
  // escalation.md) ----
  // The registrar lane records one report record per
  // (registrar, domain) in the panel's own store (content
  // writes them at recordLaunched). These pure functions
  // read that record set back: the escalation trigger, the
  // bulk-upload CSV in the format ICANN's compliance form
  // accepted from Michael by hand (case 01684242 and its
  // supplement: a `domain` header row, one domain per
  // line, nothing else — the bulk step rejects every other
  // shape), and the evidence file that rides with it.

  // The key a registrar's records collect under: its RDAP
  // name when the record carries one, else its abuse
  // contact. Lowercased; "" when neither exists (no key,
  // no records, no offer).
  function icannRegistrarKey(ri) {
    if (!ri) return "";
    return String(ri.registrar || ri.registrarAbuse || "")
      .toLowerCase().trim();
  }

  var ICANN_ESCALATION_MIN_DOMAINS = 3;
  var ICANN_ESCALATION_MIN_AGE_MS = 7 * 24 * 60 * 60 * 1000;

  // The trigger: at least MIN_DOMAINS distinct domains
  // reported to this registrar, the oldest of them at
  // least MIN_AGE old (a registrar gets a reasonable
  // window to act before ICANN hears about it — RAA
  // §3.18's "reasonable and prompt steps" is the duty the
  // escalation cites). Returns null below the trigger,
  // else { count, domains (sorted), oldestTs }.
  function icannEscalationTrigger(records, key, now) {
    if (!key || !Array.isArray(records)) return null;
    var byDomain = {};
    records.forEach(function (r) {
      if (!r || r.registrar !== key || !r.domain) return;
      var ts = typeof r.ts === "number" ? r.ts : 0;
      if (!(r.domain in byDomain) || ts < byDomain[r.domain]) {
        byDomain[r.domain] = ts;
      }
    });
    var domains = Object.keys(byDomain).sort();
    if (domains.length < ICANN_ESCALATION_MIN_DOMAINS) {
      return null;
    }
    var oldest = Math.min.apply(null, domains.map(
      function (d) { return byDomain[d]; }));
    if (!oldest || (now - oldest) < ICANN_ESCALATION_MIN_AGE_MS) {
      return null;
    }
    return { count: domains.length, domains: domains,
      oldestTs: oldest };
  }

  // The bulk-upload CSV, exactly the accepted shape:
  // header row `domain`, one domain per line, no quotes,
  // no extra columns, no trailing commentary.
  function buildIcannDomainCsv(domains) {
    var rows = ["domain"];
    (domains || []).forEach(function (d) {
      var v = String(d || "").trim().toLowerCase();
      if (v) rows.push(v);
    });
    return rows.join("\n") + "\n";
  }

  // The evidence file: the escalation narrative (registrar,
  // the domain set, the window, the RAA §3.18 duty), then
  // the registrar complaint for the message on screen,
  // then the original sample (headers + body). `esc`
  // carries { registrar, registrarAbuse, domains, count,
  // oldestTs } as the panel assembled them (post-liveness:
  // only still-live domains ride).
  function buildIcannEvidence(a, esc) {
    if (!a || !esc) return null;
    var L = [];
    var regName = esc.registrar || esc.registrarAbuse ||
      "the registrar";
    L.push("ICANN Contractual Compliance \u2014 escalation " +
      "of registrar abuse reports");
    L.push("");
    L.push("Registrar: " + regName +
      (esc.registrarAbuse ? " (abuse contact: " +
        esc.registrarAbuse + ")" : ""));
    L.push("Domains reported to this registrar and not " +
      "actioned: " + esc.count + " (listed in the " +
      "accompanying CSV)");
    (esc.domains || []).forEach(function (d) {
      L.push("  - " + d);
    });
    if (esc.oldestTs) {
      L.push("Oldest report: " +
        new Date(esc.oldestTs).toISOString().slice(0, 10));
    }
    L.push("");
    L.push("Each domain above was reported to the " +
      "registrar's published abuse contact with full " +
      "evidence when the spam arrived. The reported sites " +
      "were still live when this escalation was prepared. " +
      "Under the 2013 Registrar Accreditation Agreement " +
      "\u00a73.18, a registrar must take reasonable and " +
      "prompt steps to investigate and respond to abuse " +
      "reports. This filing asks ICANN Contractual " +
      "Compliance to review the registrar's handling of " +
      "these reports.");
    L.push("");
    L.push("---- The registrar complaint for the domain " +
      "in the open message ----");
    L.push("");
    var rc = buildRegistrarComplaint(a);
    if (rc && rc.body) {
      L.push("To: " + rc.to);
      L.push("Subject: " + rc.subject);
      L.push("");
      L.push(rc.body);
    } else {
      L.push("Domain: " + (a.senderDomain || "unknown"));
      L.push("From: " + (a.from || "unknown"));
      L.push("Subject: " + (a.subject || "unknown"));
      L.push("Received: " + utcStamp(effectiveDate(a)));
      if (a.ip) L.push("Originating IP: " + a.ip);
    }
    L.push("");
    L.push("---- Original message sample ----");
    L.push("");
    if (a.fullHeaders) {
      var th = evidenceHeaders(a);
      L.push(th.text);
      if (th.stripped) {
        L.push("[ARC/DKIM signature blocks omitted \u2014 " +
          "routing and authentication headers are complete]");
      }
      if (th.masked) L.push("[" + MASK_DISCLOSURE_LINE + "]");
    }
    if (a.bodyText) {
      L.push("");
      L.push("Message body (plain text, links defanged):");
      L.push(maskRecipientSample(defangText(stripBinaryMimeParts(
        String(a.bodyText)).slice(0, 4000)), a));
    }
    return L.join("\n");
  }

  // The panel-facing trace: fills a.websiteHost,
  // a.registrarInfo (with .freshness against the message
  // date), a.websiteComplaint and a.registrarComplaint on an
  // existing analysis, then resolves the analysis. NEVER
  // rejects — any failure leaves the new fields null and the
  // panel exactly as it was. Skips entirely (no fetches) for
  // a whitelisted mailbox provider's domain. A website that
  // resolves to the very IP and the very abuse desk the mail
  // lane already reports is suppressed: one desk, one
  // complaint — a duplicate lane would only invite a
  // duplicate send.
  // The mailbox providers' consumer From domains that the
  // host-shaped PROVIDER_WHITELIST doesn't literally contain
  // (it carries google.com, not the consumer mailbox domain — it was built for
  // sending hosts). A From at one of these is a real account
  // at a big mailbox provider: the Report lane's advice
  // already covers it, and its website/registrar trace is
  // corporate noise.
  var MAILBOX_SENDER_DOMAINS = ["gmail.com", "msn.com"];

  function traceSenderDomain(a) {
    if (!a) return Promise.resolve(a);
    var domain = String(a.senderDomain || "").toLowerCase()
      .replace(/\.$/, "");
    if (!domain) {
      domain = (senderEmail(a.from).match(/@([\w.-]+)/) || [])[1] || "";
      domain = String(domain).toLowerCase();
    }
    if (!domain || domain.indexOf(".") === -1 || whitelisted(domain) ||
        MAILBOX_SENDER_DOMAINS.indexOf(domain) !== -1) {
      a.websiteHost = null;
      a.registrarInfo = null;
      a.websiteComplaint = null;
      a.registrarComplaint = null;
      a.senderMxDomains = null;
      a.accountProvider = null;
      a.accountProviderCase = false;
      a.accountComplaint = null;
      return Promise.resolve(a);
    }
    var domainRg = registrableDomain(domain);
    return Promise.all([
      websiteHostFor(domain),
      fetchDomainRdap(domainRg),
      // Public 1.0.72 release (internal build .73): the From
      // domain's MX hosts ride the same trace — the
      // spoofed-From determination (fromDomainSpoofed below)
      // compares the sending server against them.
      mxHostDomains(domainRg),
      // v1.0.97 (the Gmail build's RC04): the RAW MX
      // hostnames, for the account-provider trace — the
      // full From domain's own MX first (a subdomain's
      // MX names the platform that operates its mail),
      // then the registrable domain's.
      mxHostsFor(domain),
      mxHostsFor(domainRg),
      // v1.0.99 respin: the published SPF/DMARC records,
      // read from DNS for the spoofed-domain notice (see
      // domainAuthRecords). Failure fields stay null.
      domainAuthRecords(domainRg)
    ]).then(function (rs) {
      var w = rs[0];
      if (w && a.ip && w.ip === a.ip && w.abuse && a.abuse &&
          String(w.abuse).toLowerCase() ===
            String(a.abuse).toLowerCase()) {
        w = null; // the mail lane already lands on this desk
      }
      a.websiteHost = w;
      var ri = parseDomainRdap(rs[1]);
      ri.freshness = ri.registered
        ? domainFreshness(ri.registered, effectiveDate(a)) : null;
      a.registrarInfo = ri;
      a.senderMxDomains = rs[2];
      a.senderAuthRecords = rs[5] ||
        { spf: null, dmarc: null };
      // v1.0.95 (false-WHOIS lane): the registrant email's
      // mail-existence verdict — an MX lookup on the
      // address's own domain through the same choke
      // point, chained into the trace so the panel reads
      // a settled value: an array (empty = no mail
      // servers publish for it) or null when no lookup
      // ran or it failed (unjudged either way).
      var regMxP = Promise.resolve(null);
      if (ri.registrant && ri.registrant.email) {
        var regEd = String(ri.registrant.email).split("@").pop()
          .trim().toLowerCase();
        if (regEd && regEd.indexOf(".") !== -1) {
          regMxP = mxHostDomains(regEd)
            .catch(function () { return null; });
        }
      }
      a.websiteComplaint = buildHostingComplaint(a);
      a.registrarComplaint = buildRegistrarComplaint(a);
      if (senderDomainBystander(a)) {
        // The forged-brand case (see senderDomainBystander):
        // the trace's own facts prove the From domain is a
        // bystander, so its two lanes close HERE, at build
        // time — not only when the panel's probe-driven
        // gate (runLaneGating) also fires. The traced
        // facts stay on the analysis; the panel reads the
        // same spoofDomainSuppressed flag its own gate
        // sets and renders the suppression note.
        a.spoofDomainSuppressed = true;
        a.websiteComplaint = null;
        a.registrarComplaint = null;
      }
      return regMxP.then(function (mx) {
        a.senderRegistrantEmailMx = mx;
        // v1.0.97 (the Gmail build's RC04): the
        // account-provider lane rides the same trace —
        // the provider identity is in the MX records
        // fetched above. The case verdict is the pure
        // predicate (headers + auth, already on the
        // analysis); the trace only resolves WHO the
        // provider is and where its desk is. Any
        // failure leaves the fields null and the panel
        // as it was.
        a.accountProviderCase = isAccountProviderCase(a);
        if (!a.accountProviderCase) {
          a.accountProvider = null;
          a.accountComplaint = null;
          return a;
        }
        var hosts = [];
        [rs[3], rs[4]].forEach(function (list) {
          (list || []).forEach(function (hh) {
            if (hosts.indexOf(hh) === -1) hosts.push(hh);
          });
        });
        return accountProviderTrace(domain, domainRg, hosts)
          .then(function (prov) {
            a.accountProvider = prov;
            a.accountComplaint = buildAccountComplaint(a);
            return a;
          });
      });
    }).catch(function () {
      a.websiteHost = a.websiteHost || null;
      a.registrarInfo = a.registrarInfo || null;
      a.websiteComplaint = null;
      a.registrarComplaint = null;
      a.accountProvider = a.accountProvider || null;
      a.accountComplaint = null;
      return a;
    });
  }

  // --- Public 1.0.72 release (internal build .73): never aim
  // the domain lanes at a spoofed From domain (Michael's
  // call, Nov 8 2026) ---
  // The website-host and registrar lanes trace the CLAIMED
  // sender domain. When that claim is forged, both complaints
  // accuse an uninvolved domain owner of running a fraud
  // operation — on the Nov 8 2026 sextortion specimen the
  // panel drafted a fraud-site complaint against the victim's
  // own domain and its real host, plus a registrar report
  // against the same domain. The spoofer never touched
  // either; he only forged the From line.
  //
  // The trigger is a COMPOSITE, and deliberately NOT the
  // details panel's "The From address is spoofed" note: that
  // note is the unconditional default for every non-Microsoft
  // message, so keying suppression to it would close the
  // domain lanes everywhere. Suppression fires only when ALL
  // THREE hold:
  //   (1) Provenance: the message did not come from the From
  //       domain's own mail infrastructure. When the domain
  //       publishes MX records, that test is decisive (the
  //       sending server's registrable domain matches none of
  //       the MX hosts' and is not the domain itself); with
  //       no MX data, the message itself must fail to
  //       authenticate as the domain — no passing DKIM and no
  //       passing SPF in the verdicts.
  //   (2) The website probe found a LIVE website on the
  //       REGISTRABLE domain of the From address (the
  //       panel's gate.senderSiteRg verdict === "live";
  //       gate.senderSite — the raw From HOST's verdict —
  //       is the fallback when no registrable verdict was
  //       taken) — independent legitimate existence. Parked
  //       does not count, and a domain with no live website
  //       (the throwaway campaign domain) never fires: its
  //       registrar lane is exactly the lane that must
  //       survive. The registrable scope is the Nov 8 2026
  //       evening fix: the lanes complain about the
  //       registrable domain (the registrar builder targets
  //       it, the MX leg reads it), so EVERY leg grades that
  //       same domain. The first build graded liveness on
  //       the raw From host, and a spoofed subdomain
  //       (support@verify.colorami.com — no website on the
  //       subdomain, a live one on colorami.com) escaped:
  //       the website lane died on the no-site gate and the
  //       registrar lane drafted a full complaint against
  //       the victim's own registrar anyway.
  //   (3) No extracted message link's domain equals the From
  //       domain — the domain is not itself the payload.
  // The panel calls this from runLaneGating (the only place
  // the site verdict exists) and, on a fire, nulls both
  // domain complaints and shows SPOOF_DOMAIN_EXPLANATION
  // where the lanes would have stood. The traced facts stay
  // on the analysis — facts are evidence.
  var SPOOF_DOMAIN_EXPLANATION = "The sender address is " +
    "spoofed, so the website and registrar of the domain in " +
    "the From line belong to somebody else \u2014 likely another " +
    "victim. No complaint was prepared against them.";
  // Provenance failure, factored out of fromDomainSpoofed
  // (the original extension's v1.0.97 refactor, ported): true when
  // the message provably did NOT come from the From
  // domain's own mail infrastructure — the sending
  // server's registrable domain is outside the domain's
  // MX host set (the full form, when the MX data exists),
  // or neither SPF nor DKIM passed (the fallback form).
  // Shared by the spoof gates and by the bystander
  // discrimination below, which asks the same question
  // about a payload row's domain.
  function provenanceFails(a) {
    if (!a) return false;
    var domRg = registrableDomain(a.senderDomain) ||
      String(a.senderDomain || "").toLowerCase();
    var mx = a.senderMxDomains;
    if (mx && mx.length) {
      var srvRg = registrableDomain(a.sendingServer || "") ||
        registrableDomain(a.host || "");
      if (!srvRg || srvRg === domRg) return false;
      return mx.indexOf(srvRg) === -1;
    }
    var auth = a.authResults || {};
    return auth.spf !== "pass" && auth.dkim !== "pass";
  }

  function fromDomainSpoofed(a, gate) {
    if (!a || !a.senderDomain) return false;
    if (!gate) return false;
    // Leg (2): the liveness verdict for the REGISTRABLE
    // domain when the panel took one (senderSiteRg); the
    // From host's own verdict (senderSite) only when it
    // didn't (the two are the same verdict whenever the
    // From host IS the registrable domain).
    // 1.0.94 (port of the original extension's 1.0.89-RC03 fix):
    // a POSITIVE not-live verdict ("parked" / "nosite")
    // still ends the question — the probe spoke, and what
    // it said is the throwaway / parked profile whose
    // lanes must survive. But a verdict of "unknown" (or
    // none) means the probe could not speak at all — it
    // runs over the network under the panel's lookups
    // opt-in, so a probe that errored or never ran leaves
    // every verdict at "unknown". That silence is what
    // let the Dec 7 2026 inbrowser.link specimen (From
    // support@colorami.com, the recipient's own
    // established domain) escape in the original extension: legs
    // (1) and (3) passed on the real analysis, and the
    // site answers plain fetches with a response the
    // classifier grades "live" — but no probe response
    // ever reached the panel, so this leg read "unknown"
    // and the registrar lane drafted a complaint against
    // the victim's own registrar. In the probe's silence
    // — and ONLY there — leg (2) may be satisfied by the
    // trace's own establishment evidence
    // (spoofLivenessFallback below).
    var siteVerdict = gate.senderSiteRg != null
      ? gate.senderSiteRg : gate.senderSite;
    if (siteVerdict === "parked" ||
        siteVerdict === "nosite") return false;
    if (siteVerdict !== "live" &&
        !spoofLivenessFallback(a, gate)) return false;
    var dom = String(a.senderDomain).toLowerCase()
      .replace(/\.$/, "");
    var domRg = registrableDomain(dom) || dom;
    // (3) A link at the From domain (or under it) makes the
    // domain the payload, not a bystander.
    var urls = a.urls || [];
    for (var i = 0; i < urls.length; i++) {
      var lh = hostOfUrl(urls[i]);
      if (!lh) continue;
      if (lh === dom ||
          lh.slice(-(dom.length + 1)) === "." + dom ||
          (registrableDomain(lh) || lh) === domRg) {
        return false;
      }
    }
    // (1) Provenance, MX form first when the data exists.
    return provenanceFails(a);
  }

  // 1.0.94 (port of the original extension's 1.0.89-RC03 fix):
  // leg (2)'s fallback, consulted ONLY when the site
  // probe could not speak (verdict "unknown" or none —
  // a positive "parked" / "nosite" verdict never
  // reaches here; fromDomainSpoofed returns before it).
  // The question is the same one leg (2) asks — does
  // this domain have an independent, established
  // existence? — answered from evidence the trace
  // already gathered over the channels the lookups
  // opt-in covers (DNS-over-HTTPS and RDAP): BOTH must
  // hold —
  //   (a) resolution: the registrable domain's DNS
  //       carries web records (the panel's
  //       gate.senderDnsRg — domainNoWebsite(rg) answered
  //       "not empty"), or the trace resolved the From
  //       domain's website to a real host with an
  //       identified operator (a.websiteHost carries an
  //       IP);
  //   (b) establishment: the registrable domain was
  //       registered more than 90 days before the
  //       message arrived — the same established line
  //       payloadDomainBystander uses. A fresh or young
  //       domain NEVER satisfies this leg: the throwaway
  //       campaign profile (registered days before the
  //       send) keeps its registrar lane even when the
  //       probe is silent, exactly as it does when the
  //       probe speaks.
  // An analysis the trace never reached (no registrar
  // record, no website host) satisfies neither — the
  // fallback speaks only on evidence in hand.
  function spoofLivenessFallback(a, gate) {
    var dnsProvesSite = !!(gate && gate.senderDnsRg === true);
    var hostResolved = !!(a.websiteHost && a.websiteHost.ip);
    if (!dnsProvesSite && !hostResolved) return false;
    var ri = a.registrarInfo;
    if (!ri || !ri.registered) return false;
    var fr = ri.freshness ||
      domainFreshness(ri.registered, effectiveDate(a));
    if (!fr || fr.fresh || !(fr.daysBefore > 90)) return false;
    return true;
  }

  // 1.0.94 (port of the original extension's 1.0.89-RC03 hard
  // rule, Michael's, Dec 7 2026, after the apex escape
  // in the RC02 live test): when the From domain's
  // registrable domain IS the recipient's own
  // registrable domain, the sender-domain Website host
  // and Registrar lanes close on that fact alone — no
  // probe verdict, no auth leg, no link leg. A message
  // addressed to mjf@colorami.com claiming to be
  // support@colorami.com is impersonating the user's
  // own mailbox domain by construction; the registrar
  // complaint those lanes would build accuses the user's
  // own domain at the user's own registrar. The panel
  // applies the standard suppression (same flag, same
  // note) when this fires. The domains the trace itself
  // skips (whitelisted providers, the mailbox-provider
  // sender domains) never fire: their lanes do not exist
  // to suppress. The recipient is the analysis's own
  // a.recipient (the To / Delivered-To address); either
  // side unparseable, no fire.
  function fromOwnDomain(a) {
    if (!a || !a.senderDomain || !a.recipient) return false;
    var dom = String(a.senderDomain).toLowerCase()
      .replace(/\.$/, "");
    if (!dom || dom.indexOf(".") === -1) return false;
    if (whitelisted(dom) ||
        MAILBOX_SENDER_DOMAINS.indexOf(dom) !== -1) {
      return false;
    }
    var m = String(a.recipient).toLowerCase()
      .match(/@([\w.-]+)/);
    if (!m) return false;
    var rdom = m[1].replace(/\.$/, "");
    if (!rdom || rdom.indexOf(".") === -1) return false;
    var domRg = registrableDomain(dom) || dom;
    var rRg = registrableDomain(rdom) || rdom;
    return !!rRg && rRg === domRg;
  }

  // The brand-bystander discrimination (Dec 4 2026, from
  // this port's own sent complaints). A DocuSign phish —
  // From dse@docusign.net, sent from an IONOS IP, envelope
  // docusign.net — produced registrar complaints against
  // docusign.com AND docusign.net and a hosting complaint
  // naming DocuSign's real support page as the fraud
  // landing page. The panel's spoof gate (fromDomainSpoofed
  // + runLaneGating) is the last line of defense, but it
  // leans on a site probe this port cannot always take,
  // and its link leg counts ANY brand-domain link — and a
  // copied brand template always carries the brand's own
  // footer links (support articles, the report-abuse
  // page), so the gate never fired. The traces below ask
  // the same question from facts the engine itself
  // gathered, at the moment the lanes are built, with the
  // payload test the codebase already trusts: the
  // message's LEAD link (primaryLink — leadWithPages put
  // the page the button points at first). Template
  // furniture deeper in the link list never makes a
  // domain the payload.

  // The sender-domain form: the From domain is an
  // established bystander when (a) provenance fails — the
  // message provably did not come from the domain's own
  // mail infrastructure; (b) the domain's registration is
  // established — more than 90 days before the message,
  // the same age line the complaint framing uses (a
  // fresh lookalike domain is campaign infrastructure,
  // never a bystander); (c) the domain's website
  // resolves — the engine's own liveness evidence, in
  // place of the panel's content probe; and (d) the
  // message's lead link is not at the From domain.
  function senderDomainBystander(a) {
    if (!a || !a.senderDomain) return false;
    var ri = a.registrarInfo;
    if (!ri || !ri.freshness || ri.freshness.fresh ||
        !(ri.freshness.daysBefore > 90)) return false;
    if (!a.websiteHost || !a.websiteHost.ip) return false;
    if (!provenanceFails(a)) return false;
    var sd = registrableDomain(a.senderDomain);
    var pl = primaryLinkDomain(a);
    if (pl && sd && pl === sd) return false;
    return true;
  }

  // The brand label of a registrable domain — its first
  // label (docusign.com and docusign.net are the same
  // brand's domains; the label is what they share).
  function domainLabel(domain) {
    return String(domain || "").split(".")[0] || "";
  }

  // The payload-row form: a link domain that shares the
  // impersonated brand's label with the From domain, is
  // not the From domain itself, is established (same
  // 90-day line), and sits behind a message whose
  // provenance fails, is the brand's own property caught
  // in the template — the support article, the community
  // page — not the operation's infrastructure. The row
  // keeps its traced facts; its registrar lane closes
  // (a registrar cannot act on the brand's content), and
  // its host lane closes too unless the row carries the
  // message's lead link — a page on the brand's own site
  // that the button actually points at is a compromise
  // the HOST can act on, so that one lane stays.
  function payloadDomainBystander(a, pd) {
    if (!a || !pd || !pd.domain || !a.senderDomain) {
      return false;
    }
    var sd = registrableDomain(a.senderDomain);
    if (!sd || pd.domain === sd) return false;
    if (!domainLabel(pd.domain) ||
        domainLabel(pd.domain) !== domainLabel(sd)) {
      return false;
    }
    if (!provenanceFails(a)) return false;
    var ri = pd.registrarInfo;
    if (!ri || !ri.registered) return false;
    var fr = ri.freshness ||
      domainFreshness(ri.registered, effectiveDate(a));
    if (!fr || fr.fresh || !(fr.daysBefore > 90)) return false;
    return true;
  }

  // v1.0.111 (RC17): the website check's DONE RECEIPT —
  // the outcome sentence the panel leaves in the probe's
  // slot (Blocked lanes) when the sender-site probe RAN
  // and found nothing, or null when no receipt is owed.
  // Michael's RC16 live test: grant the permission, come
  // back, the check runs, finds nothing, and the ask box
  // is simply GONE — no trace it ever ran, "so you kind
  // of forget what it did." The walk keeps a "— done"
  // state with an outcome line; the check now leaves the
  // same kind of receipt. The discipline:
  //   - Done means it RAN: the grant must be affirmatively
  //     in place (a.hostAccess === true — the probe spends
  //     that grant; an ungranted check is NOT CHECKED and
  //     earns no receipt, exactly the not-checked rule)
  //     and lane gating must have settled a sender-site
  //     verdict (the probe promise is created and awaited
  //     on the way to any verdict string).
  //   - A FINDING wins: when any of the check's finding
  //     flags is set (spoof suppression, forgery warning,
  //     no-website suppression, hidden host), the finding's
  //     own display is the statement and this returns null —
  //     the receipt never duplicates or contradicts it.
  //     "nosite"/"parked" verdicts always carry the
  //     suppression flag, so they land there too; the two
  //     verdicts that can reach the sentences below are
  //     "live" (graded, nothing against the sender) and
  //     "unknown" (ran, but the site answered in no way
  //     the check could grade — stated as exactly that).
  function websiteCheckReceipt(a) {
    if (!a || !a.senderDomain || a.skipComplaint) {
      return null;
    }
    if (a.hostAccess !== true) return null;
    var gate = a.laneGate;
    if (!gate || typeof gate.senderSite !== "string") {
      return null;
    }
    if (a.spoofDomainSuppressed || a.forgeryWarning ||
        a.websiteSuppressed || a.websiteHostHidden) {
      return null;
    }
    if (gate.senderSite === "live") {
      return "The sender\u2019s domain has a real website, " +
        "and nothing the check found contradicts the " +
        "sender \u2014 no forgery tell from this check.";
    }
    if (gate.senderSite === "unknown") {
      return "The sender\u2019s site did not answer in a " +
        "way the check could grade, so this check " +
        "concluded nothing either way.";
    }
    return null;
  }

  // Public 1.0.72 release (internal build .73): the
  // evidence predicate behind the sextortion FTC
  // narrative's closing spoof sentence — was the From
  // address forged, on what the headers prove? BOTH legs
  // required: the sending server's registrable domain is
  // not the From domain's, AND DKIM did not pass aligned
  // for the From domain (a.dkimAligned, precomputed in
  // analyze from the signature domains). Deliberately
  // narrower than fromDomainSpoofed above: no website
  // gate, no MX detour — the sentence it feeds states
  // exactly these two facts and no more. No server on
  // record, the domain's own server, or an aligned DKIM
  // pass (a legitimate ESP sending for the domain): not
  // proven, no claim.
  function fromAddressSpoofed(a) {
    if (!a || !a.senderDomain) return false;
    var domRg = registrableDomain(a.senderDomain) ||
      String(a.senderDomain).toLowerCase();
    var srvRg = registrableDomain(a.sendingServer || "") ||
      registrableDomain(a.host || "");
    if (!srvRg || srvRg === domRg) return false;
    if (a.dkimAligned) return false;
    return true;
  }

  function whitelisted(host) {
    host = String(host || "").toLowerCase();
    return PROVIDER_WHITELIST.some(function (w) {
      return host === w || host.endsWith("." + w);
    });
  }

  // When mail genuinely came from a mailbox provider, the header trail
  // ends there — but the SENDER'S ACCOUNT can still be reported. Tailored
  // advice per provider; null means use the generic message.
  function providerAdvice(host) {
    host = String(host || "").toLowerCase();
    function has(d) { return host === d || host.endsWith("." + d); }
    if (has("google.com") || has("googlemail.com")) {
      return "Sent from a real Gmail account — the header trail ends here. " +
        "To report the account itself, open the message in Gmail on the web " +
        "and use its \u201CReport phishing\u201D option.";
    }
    if (has("outlook.com") || has("hotmail.com") || has("live.com") ||
        has("msn.com") || has("protection.outlook.com")) {
      return "Sent from a real Microsoft account — the header trail ends here. " +
        "In Outlook, select the message and use Report \u2192 Report phishing " +
        "to flag the account.";
    }
    if (has("yahoo.com") || has("aol.com")) {
      return "Sent from a real Yahoo/AOL account — the header trail ends here. " +
        "Use your mail app's \u201CReport phishing\u201D option to flag the " +
        "sender's account.";
    }
    if (has("icloud.com") || has("me.com") || has("mac.com") || has("apple.com")) {
      return "Sent from a real iCloud account — the header trail ends here. " +
        "Forward it to reportphishing@apple.com to flag the account.";
    }
    return null;
  }

  // --- v1.0.67: Microsoft tenant-account detection (integrated
  // into the Report Abuse lane, Michael's correction Nov 2 2026:
  // NOT a separate lane) ---
  // When a phish is sent by a REAL Microsoft 365 tenant account,
  // the traced IP is a Microsoft outbound-protection pool address
  // shared by thousands of tenants. A host complaint to
  // abuse@microsoft.com reports Microsoft to Microsoft for running
  // Outlook and dies in that queue. The account itself is the
  // offender, and Microsoft's phishing desk
  // (phish@office365.microsoft.com) is the desk that can act on
  // the account. Detection requires BOTH: (1) the sending server
  // is the Outlook protection pool, and (2) SPF, DKIM and DMARC
  // all pass for the From domain — a real account, not a spoof.
  // When it fires, the EXISTING Report Abuse lane switches its
  // recipient and body (see buildComplaint's dispatch below);
  // there is no separate lane, section, or button.

  // Parse SPF/DKIM/DMARC verdicts out of Authentication-Results
  // and ARC-Authentication-Results. A mechanism is "pass" when
  // ANY auth block reports pass for it: the live first case
  // (Jessica Huber, Nov 2 2026) carries ARC results of
  // spf=pass / dkim=pass / dmarc=pass alongside a later
  // Authentication-Results block reading dkim=none / dmarc=none,
  // so requiring every block to agree would miss the real
  // account. Any other verdict is the first one seen.
  function parseAuthResults(headers) {
    var out = { spf: null, dkim: null, dmarc: null };
    if (!headers) return out;
    var blocks = getAll(headers, "authentication-results")
      .concat(getAll(headers, "arc-authentication-results"));
    var text = blocks.join("; ").toLowerCase();
    ["spf", "dkim", "dmarc"].forEach(function (mech) {
      var re = new RegExp(mech + "\\s*=\\s*([a-z]+)", "g");
      var m, first = null;
      while ((m = re.exec(text))) {
        if (first === null) first = m[1];
        if (m[1] === "pass") { out[mech] = "pass"; return; }
      }
      out[mech] = first;
    });
    return out;
  }

  function authAllPass(auth) {
    return !!(auth && auth.spf === "pass" &&
      auth.dkim === "pass" && auth.dmarc === "pass");
  }

  // Public 1.0.72 release (internal build .73): did DKIM
  // pass ALIGNED for the From domain — a dkim=pass whose
  // signature domain (header.d, or the @domain of
  // header.i) registrable-matches the From domain? The
  // verdict strings from parseAuthResults can't say this
  // (a dkim=pass for some OTHER domain proves nothing
  // about the From line), so the signature domains are
  // read here, with parseAuthResults' any-block philosophy
  // (a pass in ANY auth block counts — the Jessica Huber
  // lesson). The signature's properties run to the next
  // ";" in the block, so the scan is segment-bounded.
  function dkimAlignedPass(headers, fromDomain) {
    if (!headers || !fromDomain) return false;
    var domRg = registrableDomain(fromDomain);
    if (!domRg) return false;
    var blocks = getAll(headers, "authentication-results")
      .concat(getAll(headers, "arc-authentication-results"));
    var text = blocks.join("; ").toLowerCase();
    var re = /dkim\s*=\s*pass/g, m;
    while ((m = re.exec(text))) {
      var seg = text.slice(m.index);
      var semi = seg.indexOf(";");
      if (semi !== -1) seg = seg.slice(0, semi);
      var dm = /header\.d\s*=\s*([a-z0-9.-]+)/.exec(seg) ||
        /header\.i\s*=\s*@?([a-z0-9.-]+)/.exec(seg);
      if (dm && registrableDomain(dm[1]) === domRg) return true;
    }
    return false;
  }

  // True for the Outlook protection pool only:
  // protection.outlook.com itself or any subdomain of it
  // (mail-*.outbound.protection.outlook.com in the wild).
  // A bare outlook.com / prod.outlook.com internal hop is NOT
  // the outbound pool and does not fire this.
  function isMicrosoftProtectionHost(host) {
    var hst = String(host || "").trim().toLowerCase()
      .replace(/\.$/, "");
    if (!hst) return false;
    return hst === "protection.outlook.com" ||
      hst.endsWith(".protection.outlook.com");
  }

  // Hostnames named in Received headers, in header order.
  function receivedHosts(headers) {
    var out = [];
    getAll(headers, "received").forEach(function (v) {
      var m = String(v).match(/^\s*from\s+([A-Za-z0-9._-]+)/i);
      if (m && out.indexOf(m[1].toLowerCase()) === -1) {
        out.push(m[1].toLowerCase());
      }
    });
    return out;
  }

  // The sending server named in the Received hop that carried
  // the traced IP (falling back to the oldest Received hop).
  function sendingServerFor(headers, ip) {
    var recvd = getAll(headers, "received");
    function hostOf(v) {
      var m = String(v).match(/^\s*from\s+([A-Za-z0-9._-]+)/i);
      return m ? m[1] : null;
    }
    if (ip) {
      for (var i = recvd.length - 1; i >= 0; i--) {
        if (recvd[i].indexOf(ip) !== -1) return hostOf(recvd[i]);
      }
    }
    return recvd.length ? hostOf(recvd[recvd.length - 1]) : null;
  }

  function senderEmail(from) {
    var m = String(from || "").match(/([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
    return m ? m[1] : "";
  }

  // v1.0.72: the address this message was sent TO — the To
  // header's first address, with Delivered-To as the fallback
  // (a Bcc'd or list message can carry no usable To). The
  // send-as hint (sendAsHintFor below) compares this against
  // the signed-in account's own address: a complaint carries
  // more weight, and routes its replies correctly, when it
  // leaves from the address the spam was addressed to.
  function recipientOf(headers) {
    var to = senderEmail(getFirst(headers, "to"));
    if (to) return to;
    return senderEmail(getFirst(headers, "delivered-to"));
  }

  // --- v1.0.97 (the Gmail build's 1.0.90 RC04):
  // the Reply-To spoof tell
  // (Michael's catch in his RC03 live test, Dec 20 2026) ---
  // The worked example's message carried a blank To, a
  // Japanese ISP From — and a Reply-To at a Hotmail
  // address (OlenaZelenska01@hotmail.com). The Reply-To
  // is the spoof element: it dresses the message as a
  // Hotmail conversation while the replies it invites go
  // to an address at a big free-mail brand that has
  // nothing to do with the sender's own service. Left
  // unstated, the user has to untangle the three header
  // facts by eye. The tell fires only when ALL hold:
  //   - a Reply-To address exists;
  //   - its registrable domain differs from the From
  //     domain's (a Reply-To at the sender's own service
  //     is ordinary);
  //   - its domain is a big free-mail brand (below) —
  //     the costume is a household name, not just some
  //     other domain (a business's Reply-To at its own
  //     sister domain is not this tell).
  // Like the recipient-mismatch tell it is evidence, not
  // a gate: a flag in Red flags and a line in the
  // complaint narratives. Nothing is suppressed on it.
  var FREE_MAIL_BRANDS = {
    "gmail.com": "Gmail", "googlemail.com": "Gmail",
    "hotmail.com": "Hotmail", "outlook.com": "Outlook",
    "live.com": "Microsoft", "msn.com": "Microsoft",
    "yahoo.com": "Yahoo", "aol.com": "AOL",
    "icloud.com": "iCloud", "me.com": "iCloud",
    "mac.com": "iCloud", "proton.me": "Proton Mail",
    "protonmail.com": "Proton Mail", "gmx.com": "GMX",
    "gmx.net": "GMX", "mail.com": "Mail.com",
    "yandex.com": "Yandex", "zoho.com": "Zoho"
  };
  function replyToSpoofOf(a) {
    if (!a || !a.replyTo || !a.senderDomain) return null;
    var rt = senderEmail(a.replyTo) || String(a.replyTo);
    var rtDom = (String(rt).match(/@([\w.-]+)/) || [])[1] || "";
    rtDom = rtDom.toLowerCase().replace(/\.$/, "");
    if (!rtDom) return null;
    var rtRg = registrableDomain(rtDom) || rtDom;
    var fromRg = registrableDomain(
      String(a.senderDomain).toLowerCase()) ||
      String(a.senderDomain).toLowerCase();
    if (rtRg === fromRg) return null;
    var brand = FREE_MAIL_BRANDS[rtRg];
    if (!brand) return null;
    return { email: rt, domain: rtDom, brand: brand };
  }
  function replyToSpoofFlag(info) {
    if (!info) return null;
    return "The Reply-To is the spoof: it points at " +
      info.email + " (" + info.brand + "), not the " +
      "sender\u2019s own service \u2014 replies go to the decoy.";
  }
  function replyToSpoofLine(a) {
    var info = (a && a.replyToSpoof) || replyToSpoofOf(a);
    if (!info) return null;
    return "The message\u2019s Reply-To points at " +
      info.email + " \u2014 a " + info.brand + " address, " +
      "not the sender\u2019s own service. The Reply-To is " +
      "the spoof element: anyone who replies writes to " +
      "that decoy address, not to the sender.";
  }

  // Where Microsoft tenant-account reports go (the phishing
  // desk). junk@office365.microsoft.com is the mere-spam sibling;
  // this addon reports phishing accounts, so the phish desk it is.
  var MS_PHISH_DESK = "phish@office365.microsoft.com";

  // The account report that REPLACES the host complaint inside
  // the Report Abuse lane for a real Microsoft tenant account.
  // Same {to, subject, body} shape as buildComplaint, same
  // header/body caps, same trimHeaders treatment. NOTE on
  // attachments: Microsoft's filters 550-block raw .eml
  // attachments (proven in the manual Nov 2 2026 send, which
  // had to ZIP the original), and the compose lane this
  // addon drives cannot attach a ZIP either — so the full
  // headers ride IN THE BODY, exactly as the normal complaint
  // already carries them. No .eml attachment is designed in.
  function buildMsAccountReport(a, opts) {
    opts = opts || {};
    var headerCap = opts.headerCap != null ? opts.headerCap : 8000;
    var bodyCap = opts.bodyCap != null ? opts.bodyCap : 4000;
    if (!a) return null;
    var account = senderEmail(a.from) || a.from || "unknown";
    var domain = (String(account).match(/@([\w.-]+)/) || [])[1] ||
      a.senderDomain || "unknown";
    var server = a.host || a.sendingServer || "unknown";
    var auth = a.authResults || {};
    function av(k) { return auth[k] ? String(auth[k]) : "unknown"; }
    var L = [];
    L.push("Hello Microsoft Phishing Team,");
    L.push("");
    pushDoNotForward(L);
    L.push("");
    L.push("I received a phishing / spam message sent by a real " +
      "Microsoft 365 account. I am reporting the account itself.");
    L.push("");
    L.push("  Sender account: " + account);
    L.push("  Subject:        " + (a.subject || "unknown"));
    L.push("  Date received:  " + (effectiveDate(a) || "unknown"));
    L.push("  Sending server: " + displayHost(server));
    L.push("  Source IP:      " + (a.ip || "unknown") +
      " (Microsoft's shared outbound protection pool — not the " +
      "sender's own server)");
    L.push("  Authentication: SPF " + av("spf") + ", DKIM " +
      av("dkim") + ", DMARC " + av("dmarc") +
      " for " + domain + " — this is a live tenant account, " +
      "not a spoofed address.");
    // v1.0.68: the no-website tell, as one body line — only
    // when investigate confirmed it (senderDomainNoWebsite is
    // set solely on a confirmed-empty DNS result).
    if (a.senderDomainNoWebsite) {
      L.push("  Website:        " + domain + " has no website " +
        "(no A or AAAA records for the domain or www." + domain +
        "). It exists only to send mail.");
    }
    if (a.urls && a.urls.length) {
      L.push("  Links in message (defanged so spam filters don't eat this report — read hxxps as https and [.] as .):");
      a.urls.slice(0, 10).forEach(function (u) { L.push("    - " + maskRecipientSample(defangUrl(u), a)); });
    }
    L.push("");
    var prsM = priorReportSection(a.priorReports);
    if (prsM) { L.push(prsM); L.push(""); }
    L.push("The account itself is the offender. The sending IP is " +
      "Microsoft's shared outbound pool, used by thousands of " +
      "unrelated tenants, so action against the IP or a host " +
      "complaint to the IP's abuse contact cannot stop this " +
      "sender. Please investigate this account and take " +
      "appropriate action on the account.");
    L.push("");
    if (a.fullHeaders) {
      var th = evidenceHeaders(a);
      var fh = th.text;
      var truncated = fh.length > headerCap;
      if (truncated) fh = fh.slice(0, headerCap);
      L.push("Full headers (plain text, as received):");
      fh.split("\n").forEach(function (ln) { L.push("  " + ln); });
      if (th.stripped) L.push("  [ARC/DKIM signature blocks omitted — routing and authentication headers are complete]");
      if (truncated) L.push("  [headers truncated at " + headerCap + " characters]");
    if (th.masked) L.push("  [" + MASK_DISCLOSURE_LINE + "]");
      L.push("");
    } else {
      L.push("Key headers as evidence:");
      L.push("  Message-ID: " + (a.messageId || "unknown"));
      if (a.ingressReceived) L.push("  " + ingressLine(a));
      L.push("");
    }
    if (a.bodyText && bodyCap > 0) {
      var bt = maskRecipientSample(defangText(stripBinaryMimeParts(
        String(a.bodyText)).slice(0, bodyCap)), a);
      L.push("Message body (plain text, links defanged so spam filters don't eat this report — read hxxps as https and [.] as .):");
      bt.split("\n").forEach(function (ln) { L.push("  " + ln); });
      L.push("");
    }
    L.push("Thank you.");
    L.push("");
    L.push("@SeraphSheriff");
    return {
      to: MS_PHISH_DESK,
      subject: "Phishing account report: " + account,
      body: L.join("\n")
    };
  }

  // v1.0.68: the details-panel note for the Microsoft
  // tenant-account case. The generic panel line ('The "From"
  // address is makeup. The IP is the face underneath.') is
  // BACKWARDS here: the From account is real and is itself the
  // offender, and the IP is just Microsoft's shared outbound
  // pool. Michael's live test of v1.0.67 caught the old line
  // sitting on the Huber message; this is the flipped line,
  // naming the account. It gains the no-website sentence only
  // when investigate confirmed it (a.senderDomainNoWebsite —
  // set solely on a confirmed-empty DNS result, never on an
  // error). Returns null when the case doesn't fire.
  function msDetailsNote(a) {
    if (!a || !(a.msAccountReport || isMsAccountCase(a))) return null;
    var account = senderEmail(a.from) || a.from || "The sender account";
    var note = "No makeup this time: " + account + " is the face. " +
      "The IP is just Microsoft's shared mail truck.";
    if (a.senderDomainNoWebsite) {
      var domain = (String(account).match(/@([\w.-]+)/) || [])[1] ||
        a.senderDomain || "";
      if (domain) {
        note += " " + domain + " doesn't even run a website. " +
          "It exists only to send mail.";
      }
    }
    return note;
  }

  // True when the analysis (headers + optionally the PTR host /
  // RDAP org gathered by investigate) is the Microsoft
  // tenant-account case: protection-pool sending server AND
  // SPF/DKIM/DMARC all passing.
  function isMsAccountCase(a) {
    if (!a || !authAllPass(a.authResults)) return false;
    if (a.msProtectionHost) return true;
    if (isMicrosoftProtectionHost(a.host)) return true;
    if (isMicrosoftProtectionHost(a.sendingServer)) return true;
    var hosts = a.receivedHosts || [];
    for (var i = 0; i < hosts.length; i++) {
      if (isMicrosoftProtectionHost(hosts[i])) return true;
    }
    return false;
  }

  // The abuse POC's identity (fn / email / handle) of the first
  // abuse-role entity in the record, nested or top-level — the
  // same traversal as extractAbuse. The POC is where an emailed
  // complaint actually lands, so when a provider parks one
  // dedicated cloud-abuse desk on a block, that identity says
  // "cloud" even when the net name and org don't (see below).
  function abusePoc(obj) {
    if (!obj || !obj.entities) return null;
    for (var i = 0; i < obj.entities.length; i++) {
      var ent = obj.entities[i];
      var roles = (ent.roles || []).map(function (r) {
        return String(r).toLowerCase();
      });
      if (roles.indexOf("abuse") !== -1) {
        return {
          fn: String(vcardFn(ent.vcardArray) || ""),
          email: String(vcardEmail(ent.vcardArray) || ""),
          handle: String(ent.handle || "")
        };
      }
      var nested = abusePoc(ent);
      if (nested) return nested;
    }
    return null;
  }

  // Hyperscaler CLOUD blocks: spam sent from a rented cloud VM
  // traces to the provider's giant network block (GOOGLE-CLOUD,
  // an Amazon allocation, MSFT ...). The RDAP abuse contact
  // exists, but those compliance desks are deflection-grade —
  // the providers' abuse FORMS are the lane that acts (the
  // OVHcloud lesson, one size up). Detection reads only the RDAP
  // identity already fetched (network name, registrant org, and
  // the abuse POC's identity) and demands a cloud-provider
  // identity, so big MAILBOX providers never trip it:
  // Mailbox-provider sending is the skipComplaint path and stays
  // untouched.
  // Returns "google" | "aws" | "azure" | "alibaba" | null.
  function hyperscalerOf(rdap) {
    if (!rdap) return null;
    var net = String(rdap.name || "").toUpperCase();
    var org = "";
    var ents = rdap.entities || [];
    for (var i = 0; i < ents.length; i++) {
      var roles = (ents[i].roles || []).map(function (r) {
        return String(r).toLowerCase();
      });
      if (roles.indexOf("registrant") !== -1) {
        org = String(vcardFn(ents[i].vcardArray) || "").toUpperCase();
        if (org) break;
      }
    }
    var poc = abusePoc(rdap) || { fn: "", email: "", handle: "" };
    var pocFn = poc.fn.toUpperCase();
    var pocEmail = poc.email.toLowerCase();
    var pocHandle = poc.handle.toUpperCase();
    // Google Cloud — net names like GOOGLE-CLOUD, a Google
    // Cloud org, OR the GC Abuse POC. The POC signal is load-
    // bearing: some Cloud allocations wear neither marker —
    // GOOGL-2 (NET-34-128-0-0-1) is plain "Google LLC" space by
    // name/org, but its abuse desk is the same GCABU-ARIN
    // "GC Abuse" <google-cloud-compliance@google.com> as
    // GOOGLE-CLOUD's, so the complaint lands on Cloud
    // Compliance either way. Plain GOOGLE / GOGL blocks do NOT
    // carry that POC (verified 2026-10-28 on 142.250.80.1 and
    // 8.8.8.8: ABUSE5250-ARIN "Abuse" <network-abuse@google
    // .com>), so generic Google addresses never fire this.
    if ((net.indexOf("GOOGLE") !== -1 && net.indexOf("CLOUD") !== -1) ||
        org.indexOf("GOOGLE CLOUD") !== -1 ||
        pocEmail === "google-cloud-compliance@google.com" ||
        pocHandle === "GCABU-ARIN" ||
        pocFn.indexOf("GC ABUSE") !== -1) return "google";
    // Amazon AWS — AMAZON / AMAZON-EC2-* net names, or an Amazon
    // registrant org (some AWS allocations carry handle-style
    // net names — the 52.0.0.0/10 block is "AT-88-Z" — so the
    // registrant org is the reliable marker there), OR the
    // AEA8-ARIN "Amazon EC2 Abuse" POC, which rides every AWS
    // allocation checked (AT-88-Z, AMAZON-S3; 2026-10-28).
    if (net.indexOf("AMAZON") !== -1 || /(^|[-_])AWS([-_]|$)/.test(net) ||
        org.indexOf("AMAZON") !== -1 ||
        pocFn.indexOf("AMAZON EC2") !== -1) return "aws";
    // Microsoft Azure — AZURE net names, or MICROSOFT / MSFT
    // net names registered to Microsoft Corporation. Deliber-
    // ately NOT keyed on the abuse POC: MAC74-ARIN "Microsoft
    // Abuse Contact" <abuse@microsoft.com> is Microsoft's
    // general abuse desk (mail included), not cloud-distinct.
    if (net.indexOf("AZURE") !== -1 ||
        (/(^|[-_])(MICROSOFT|MSFT)([-_]|$)/.test(net) &&
         org.indexOf("MICROSOFT") !== -1)) return "azure";
    // Alibaba Cloud (v1.0.80) — ALIBABA / ALIYUN net names
    // (APNIC space: ALIBABA-CN-NET and kin), or an Alibaba
    // registrant org ("Alibaba (China) Technology Co.,
    // Ltd.", "Alibaba Cloud LLC"). Alibaba's abuse desk
    // answered Michael's emailed complaint within minutes
    // (Nov 24 2026) but closed by directing reports to its
    // Reporting Center — the same form-preference pattern
    // as the desks above, so Alibaba Cloud IP space joins
    // them. The panel kit keeps the email door (the hint's
    // emailTo): Alibaba's own documentation lists the
    // address as a reporting method in its own right.
    if (net.indexOf("ALIBABA") !== -1 ||
        net.indexOf("ALIYUN") !== -1 ||
        org.indexOf("ALIBABA") !== -1) return "alibaba";
    return null;
  }

  function stripTags(html) {
    return String(html)
      .replace(/<img\b[^>]*\balt="([^"]*)"[^>]*>/gi, " $1 ")
      .replace(/<[^>]+>/g, " ")
      .replace(/&amp;/g, "&").replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">").replace(/&quot;/g, '"')
      .replace(/&#39;/g, "'");
  }

  // v1.0.65 test2 (Michael's live catch, 2026-10-30): phish kits
  // ship hrefs with multiplied slashes — the Safe Browsing lane
  // was handed "https://////w2.xiongmao-outdoor.com////////
  // g4herty////////s234r3wa1.html" verbatim and the mangled
  // string landed in the report form's URL field. A user cannot
  // be expected to clean slashes by hand, so collection
  // normalizes every URL: in the part before any ? or #, each
  // run of 2+ slashes collapses to one and the scheme separator
  // comes out as exactly "://". Query and fragment pass through
  // byte-for-byte (a "//" inside a query value can be data, not
  // sloppiness), an already-clean URL is unchanged, and a string
  // with no http(s) scheme is returned as-is. Runs here, inside
  // extractUrls(), so every downstream lane — Safe Browsing and
  // FTC stash/prefill, the URL picker, complaint text, form-kit
  // evidence — gets the clean form, and defangUrl() parses it
  // again (it silently no-ops on a slash-mangled URL).
  function normalizeUrl(u) {
    // v1.0.99 respin (Michael's httpbin test, Dec 25
    // 2026): the HTML part carries &amp; where the text
    // part carries &, so the same link extracted twice
    // and rendered two walk buttons. Entity-decode the
    // ampersand forms before anything compares URLs.
    var s = String(u)
      .replace(/&amp;/gi, "&")
      .replace(/&#0*38;/g, "&")
      .replace(/&#x0*26;/gi, "&");
    var m = s.match(/^(https?:)\/+([\s\S]*)$/i);
    if (!m) return s;
    var rest = m[2];
    var cut = rest.length;
    var qi = rest.indexOf("?"), fi = rest.indexOf("#");
    if (qi !== -1 && qi < cut) cut = qi;
    if (fi !== -1 && fi < cut) cut = fi;
    return m[1] + "//" +
      rest.slice(0, cut).replace(/\/{2,}/g, "/") + rest.slice(cut);
  }

  function extractUrls(text) {
    var urls = [];
    var m;
    URL_RE.lastIndex = 0;
    while ((m = URL_RE.exec(text))) {
      var u = m[0].replace(/[.,;!)\]}"'=]+$/, "");
      u = normalizeUrl(u);
      if (u && urls.indexOf(u) === -1 && urls.length < 20) urls.push(u);
    }
    // v1.0.99 respin (Michael's httpbin test, Dec 25
    // 2026): a URL that appears only nested inside
    // another listed URL's query/fragment (the
    // ?url=https://example.com/ shape) is that link's
    // cargo, not a link of its own — it stood as its
    // own payload row and walk button, and its prior
    // presence then hid the walk's destination. Drop
    // nested-only URLs; the walk surfaces the real
    // destination when the user approves the link.
    return urls.filter(function (u) {
      var variants = [u,
        u.replace(/^https:/i, "http:"),
        u.replace(/^http:/i, "https:")];
      return !urls.some(function (v) {
        if (v === u) return false;
        var cut = v.search(/[?#]/);
        if (cut === -1) return false;
        var tail = v.slice(cut);
        return variants.some(function (x) {
          return tail.indexOf(x) !== -1;
        });
      });
    });
  }

  // v1.0.64 (Michael's live-test catch, 2026-10-28): an asset URL —
  // one whose path ends in an image/media/font/style extension —
  // is set dressing (a hotlinked logo, a tracking pixel), never the
  // phishing landing page. Both report lanes lead with urls[0]
  // (the FTC "Phishing URL:" line, the Safe Browsing URL field),
  // and on the Medicare Kit lure that slot went to a Wikimedia
  // logo (.svg.png) while the real phish page sat third.
  function isAssetUrl(u) {
    var p = String(u).split(/[?#]/)[0].toLowerCase();
    return /\.(png|jpe?g|gif|svg|webp|bmp|ico|tiff?|avif|mp4|mp3|woff2?|ttf|css)$/.test(p);
  }

  // Stable partition: page candidates first (original order),
  // asset URLs after (original order). Nothing is dropped — the
  // complaint body still quotes every link as evidence — only the
  // ORDER changes, so urls[0] is a page whenever the message has
  // one. If every link is an asset, the order is untouched.
  function leadWithPages(urls) {
    var pages = [], assets = [];
    urls.forEach(function (u) { (isAssetUrl(u) ? assets : pages).push(u); });
    return pages.concat(assets);
  }

  // --- v1.0.98: link-type classification (the furniture fix,
  // Dec 5 2026) ----------------------------------------------
  // extractUrls scans raw text, so until now it could not tell
  // a link the reader CLICKS from a resource the message merely
  // LOADS or a namespace it merely NAMES. Ordering (leadWith
  // Pages above) fixed which URL leads; it never stopped the
  // payload-domain trace from building complaint lanes against
  // a domain whose only URLs were set dressing. The live case:
  // an iCloud phish whose only anchor link was a Google Cloud
  // Storage page, dressed with a hotlinked Wikimedia Commons
  // logo, a scout council's alert icon, and an XHTML DTD — and
  // the port drafted a registrar complaint to MarkMonitor
  // about wikimedia.org (the logo named as the "Advertised
  // page"), a hosting complaint to Wikimedia, and a registrar
  // complaint to Gandi about w3.org (the DTD). Three
  // bystanders, one root cause: no link TYPES.
  //
  // The raw markup survives into analyze (bodyText and the
  // decoded MIME part bodies are scanned WITH their tags), so
  // the classification reads the real tag context instead of
  // guessing from the bare string:
  //   * a URL that appears as an <a>/<area> href target is a
  //     page candidate, whatever its extension — a clickable
  //     image link is still the destination;
  //   * a URL whose every occurrence sits inside a furniture
  //     construct — an image/media element, a src/poster/
  //     background attribute, a stylesheet reference, a
  //     DOCTYPE, a namespace declaration — is furniture-only:
  //     it stays in the evidence link list, but its domain
  //     gets no registrar or hosting lane and is never named
  //     as an advertised page;
  //   * anything else (bare text, a form action, an attribute
  //     this pass does not strip) stays a page candidate —
  //     the strip is deliberately conservative, so a miss
  //     costs a lane review, never a bystander complaint.
  // isAssetUrl remains as the backstop: in an HTML message,
  // an asset-extension URL that is neither an anchor target
  // nor part of the visible text is a resource reference
  // even when it sat in a construct the strip does not know.

  // The source with every furniture construct removed: what
  // remains can still carry anchors, bare-text URLs and form
  // actions — the page candidates.
  function stripFurnitureContexts(html) {
    var s = String(html == null ? "" : html);
    // The DOCTYPE (its quoted strings name the DTD) and
    // comments.
    s = s.replace(
      /<!DOCTYPE(?:[^>"']|"[^"]*"|'[^']*'|\[[\s\S]*?\])*>/gi, " ");
    s = s.replace(/<!--[\s\S]*?-->/g, " ");
    // Script and style bodies: resource references only,
    // never visible text or click targets.
    s = s.replace(/<script\b[\s\S]*?<\/script\s*>/gi, " ");
    s = s.replace(/<style\b[\s\S]*?<\/style\s*>/gi, " ");
    // Whole elements whose only URL is a resource they
    // load: images and their kin, stylesheet/icon links,
    // the base element, meta references (og:image and
    // friends).
    s = s.replace(
      /<(?:img|source|track|embed|link|base|meta)\b[^>]*>/gi,
      " ");
    // Resource attributes on any remaining element (video
    // and audio src/poster, table backgrounds, object
    // data, iframe src...).
    s = s.replace(
      /\s(?:src|srcset|poster|background|data)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi,
      " ");
    // Namespace declarations: an xmlns URI names a
    // vocabulary; nothing fetches it and nobody clicks it.
    s = s.replace(
      /\sxmlns(?::[\w.-]+)?\s*=\s*(?:"[^"]*"|'[^']*')/gi, " ");
    s = s.replace(
      /\s(?:xsi:)?schemalocation\s*=\s*(?:"[^"]*"|'[^']*')/gi,
      " ");
    // CSS resource references in what is left (style
    // attributes on ordinary elements).
    s = s.replace(
      /url\(\s*(?:"[^"]*"|'[^']*'|[^)]*)\)/gi, "url()");
    s = s.replace(/@import\s+(?:"[^"]*"|'[^']*')/gi, " ");
    return s;
  }

  // The URLs a reader can actually click: <a> and <area>
  // href targets, run through the same extraction pipeline
  // (trim + normalize) as the message's own URL list so the
  // strings compare equal.
  function extractAnchorUrls(html) {
    var vals = [];
    var tagRe = /<(?:a|area)\b[^>]*>/gi;
    var m;
    var src = String(html == null ? "" : html);
    while ((m = tagRe.exec(src))) {
      var hm = /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i
        .exec(m[0]);
      if (hm) vals.push(hm[1] || hm[2] || hm[3] || "");
    }
    return extractUrls(vals.join(" "));
  }

  // The furniture-only subset of `urls`. rawSources are the
  // decoded bodies as analyze read them (markup intact);
  // textSources are their tag-stripped forms (what the
  // reader sees).
  function furnitureOnlyUrls(urls, rawSources, textSources) {
    var anchors = {}, pages = {}, visible = {};
    (rawSources || []).forEach(function (src) {
      extractAnchorUrls(src).forEach(function (u) {
        anchors[u] = 1;
      });
      extractUrls(stripFurnitureContexts(src))
        .forEach(function (u) { pages[u] = 1; });
    });
    (textSources || []).forEach(function (src) {
      extractUrls(src).forEach(function (u) {
        pages[u] = 1;
        visible[u] = 1;
      });
    });
    var hasHtml = (rawSources || []).some(function (src) {
      return /<[a-z!]/i.test(String(src || ""));
    });
    return (urls || []).filter(function (u) {
      if (anchors[u]) return false;
      if (!pages[u]) return true;
      return hasHtml && isAssetUrl(u) && !visible[u];
    });
  }

  // One URL's verdict against an analysis: true when the
  // message only ever shows it as furniture.
  function isFurnitureUrl(a, u) {
    return !!(a && a.furnitureUrls &&
      a.furnitureUrls.indexOf(String(u)) !== -1);
  }

  function redFlags(fromAddr, urls, text) {
    var flags = [];
    var dm = (String(fromAddr || "").match(/@([\w.-]+)/) || [])[1] || "";
    dm = dm.toLowerCase();
    var tld = dm.indexOf(".") !== -1 ? dm.split(".").pop() : "";
    if (SKETCHY_TLDS.indexOf(tld) !== -1) {
      flags.push("Sender uses a ." + tld + " domain — throwaway domains scammers burn through by the dozen.");
    }
    var urlHosts = {};
    urls.forEach(function (u) {
      var hm = u.match(/https?:\/\/([^/]+)/);
      if (hm) urlHosts[hm[1].toLowerCase().replace(/^www\./, "")] = 1;
    });
    urlHosts = Object.keys(urlHosts);
    if (dm && urlHosts.length && !urlHosts.some(function (h) {
      return dm.indexOf(h) !== -1 || h.indexOf(dm) !== -1;
    })) {
      flags.push("The links go somewhere completely different from the sender's domain — classic redirector trick.");
    }
    var low = String(text || "").toLowerCase();
    [["act now", "pressure tactic ('act now')"],
     ["limited time", "pressure tactic ('limited time')"],
     ["verify your account", "phishing phrase ('verify your account')"],
     ["suspended", "threat that your account is 'suspended'"],
     ["gift card", "gift-card mention — huge scam marker"],
     ["{{", "unfilled template placeholders like {{date}} — mass-sent phish kit"]
    ].forEach(function (pair) {
      if (low.indexOf(pair[0]) !== -1) flags.push("Contains " + pair[1] + ".");
    });
    return { flags: flags, senderDomain: dm, urlHosts: urlHosts };
  }

  // --- Public 1.0.72 release (internal build .73): sextortion
  // detection (Michael's call, Nov 8 2026) ---
  // A sextortion message is a ransom bluff: the sender claims
  // to have recorded the recipient through their webcam on an
  // adult site and demands crypto payment under a deadline.
  // It is not phishing (no impersonator, usually no lure
  // link), and Michael ruled it is not "fraud" for lane
  // purposes either — the FTC lane carries it, and the
  // classifier never reads this flag, so the APWG + CISA
  // forward stays hidden. Detection is deliberately
  // conservative: a crypto wallet PLUS at least one demand
  // marker, or at least THREE distinct extortion markers. A
  // single marker (a legitimate mail mentioning "webcam"
  // once) never flags.
  var SEXTORTION_WALLET_RES = [
    /\b0x[a-fA-F0-9]{40}\b/,              // Ethereum
    /\bbc1[a-z0-9]{25,60}\b/i,            // Bitcoin (bech32)
    /\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b/ // Bitcoin (legacy)
  ];
  var SEXTORTION_MARKERS = [
    /recorded you/,
    /webcam/,
    /embarrassing videos?/,
    /adult sites?/,
    /embedded malware/,
    /installed malware/,
    /access to your device/,
    /camera and microphone/,
    /send (it|the video|this) to (your|all) contacts/,
    /pay in bitcoin/,
    /buy bitcoin/,
    /within (24|48|72) hours/,
    /or i will (send|leak|publish|share)/
  ];
  function detectSextortion(text) {
    var raw = String(text || "");
    var wallet = null;
    for (var i = 0; i < SEXTORTION_WALLET_RES.length; i++) {
      var wm = raw.match(SEXTORTION_WALLET_RES[i]);
      if (wm) { wallet = wm[0]; break; }
    }
    var low = raw.toLowerCase();
    var hits = 0;
    SEXTORTION_MARKERS.forEach(function (re) {
      if (re.test(low)) hits++;
    });
    return {
      flagged: !!((wallet && hits >= 1) || hits >= 3),
      wallet: wallet
    };
  }

  // Defang a URL for safe transit inside an abuse complaint: hxxp(s)
  // scheme and bracketed dots in the host. A complaint that quotes live
  // phishing links scores as spam at the receiving desk's filter — the
  // report gets eaten (or the reporter listed) before a human sees it.
  // The path stays byte-for-byte intact so the desk loses nothing.
  function defangUrl(u) {
    var s = String(u || "");
    var m = s.match(/^(https?):\/\/([^/?#]+)([\s\S]*)$/i);
    if (!m) return s;
    var scheme = m[1].toLowerCase() === "https" ? "hxxps" : "hxxp";
    return scheme + "://" + m[2].replace(/\./g, "[.]") + m[3];
  }

  // Defang every URL inside a block of text (for quoted message bodies).
  function defangText(t) {
    return String(t || "").replace(/(https?):\/\/([A-Za-z0-9\-._~%!$&'()*+,;=]+)/gi,
      function (m, scheme, host) {
        return (scheme.toLowerCase() === "https" ? "hxxps" : "hxxp") +
          "://" + host.replace(/\./g, "[.]");
      });
  }

  // Cryptographic signature headers (Google's ARC seals, the sender's
  // DKIM) are kilobytes of base64 that say nothing an abuse desk can
  // act on — the desk needs the routing chain and the authentication
  // VERDICTS, which live in Received / Authentication-Results. Left
  // in, the signatures bloat a complaint until the compose URL
  // refuses it outright (v1.0.57 field failure: Error 400 on
  // the compose link). Strip the signature blocks, folded lines and all.
  var SIGNATURE_HEADERS = {
    "arc-seal": true, "arc-message-signature": true,
    "dkim-signature": true, "domainkey-signature": true
  };

  // -------------------------------------------------------
  // Reporter privacy (v1.0.97: ported from the Gmail
  // build's 1.0.90 RC06-RC07) — after a host forwarded
  // the owner's complaint, reporter's address included,
  // to the accused customer (Zenlayer). Two halves:
  // (1) the reporter's own address is masked in every
  // header sample the addon emits — complaint bodies
  // and form evidence alike (evidenceHeaders below is
  // the header block every builder now emits through);
  // (2) host / provider complaints carry a
  // do-not-forward notice. The mask: Delivered-To /
  // X-Original-To values wholesale, the Received
  // "for <...>" clause, and the reporter's own address
  // on To / Cc lines; the replacement is
  // recipient@masked.invalid (RFC 2606 — it can never
  // resolve or be a real mailbox). Masking is ON
  // unless the analysis carries maskRecipient ===
  // false (the panel toggle). The notice text is the
  // Gmail build's, carried verbatim — the owner
  // approved it as-is.
  var MASKED_RECIPIENT = "recipient@masked.invalid";
  var MASK_DISCLOSURE_LINE = "Recipient address masked for " +
    "reporter privacy; full unmodified sample available " +
    "on request.";
  var EMAIL_TOKEN_RE =
    /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;

  function escapeRegExp(s) {
    return String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  // v1.0.99 (Michael's ruling, Dec 24 2026, after the
  // west.cn complaint leaked his address in
  // X-Gmail-Fetch-Info and Envelope-to): the mask is no
  // longer a header-name list. Harvest every form of
  // the reporter's address — the analysis recipient,
  // plus addresses in Delivered-To / X-Original-To /
  // Envelope-to / X-Gmail-Fetch-Info — build one global,
  // case-insensitive regex per address, and sweep the
  // WHOLE emitted sample. Encoded forms
  // (user%40domain, user=40domain) ride the same sweep.
  // Sender / abuse / DKIM addresses are evidence and
  // are never harvested, so they survive untouched.
  var MASK_HARVEST_HEADERS = {
    "delivered-to": true, "x-original-to": true,
    "envelope-to": true, "x-gmail-fetch-info": true
  };
  function harvestRecipientAddresses(text, recipient) {
    var targets = {};
    var rcpt = String(recipient || "").trim().toLowerCase();
    if (rcpt && rcpt.indexOf("@") !== -1) targets[rcpt] = true;
    var current = null;
    String(text || "").split("\n").forEach(function (ln) {
      if (!/^[ \t]/.test(ln)) {
        var m = ln.match(/^([A-Za-z0-9-]+):/);
        current = m ? m[1].toLowerCase() : null;
      }
      if (current && MASK_HARVEST_HEADERS[current]) {
        (ln.match(EMAIL_TOKEN_RE) || []).forEach(function (e) {
          targets[e.toLowerCase()] = true;
        });
      }
    });
    return Object.keys(targets);
  }
  function recipientMaskRes(addresses) {
    var res = [];
    (addresses || []).forEach(function (t) {
      var at = t.lastIndexOf("@");
      if (at < 1) return;
      var local = t.slice(0, at), domain = t.slice(at + 1);
      res.push(new RegExp(escapeRegExp(t), "gi"));
      res.push(new RegExp(
        escapeRegExp(local) + "%40" + escapeRegExp(domain), "gi"));
      res.push(new RegExp(
        escapeRegExp(local) + "=40" + escapeRegExp(domain), "gi"));
    });
    return res;
  }
  function sweepRecipientMask(text, addresses) {
    var out = String(text || "");
    recipientMaskRes(addresses).forEach(function (re) {
      out = out.replace(re, MASKED_RECIPIENT);
    });
    return out;
  }
  // Body samples get the same sweep (greetings,
  // unsubscribe links): harvest from the message's own
  // headers plus the analysis recipient.
  function maskRecipientSample(text, a) {
    if (!a || a.maskRecipient === false) return String(text || "");
    return sweepRecipientMask(text,
      harvestRecipientAddresses(a.fullHeaders, a.recipient));
  }
  function maskRecipientHeaders(text, recipient) {
    var addresses = harvestRecipientAddresses(text, recipient);
    var lines = String(text || "").split("\n");
    var current = null;
    var out = lines.map(function (ln) {
      if (!/^[ \t]/.test(ln)) {
        var m = ln.match(/^([A-Za-z0-9-]+):/);
        current = m ? m[1].toLowerCase() : null;
      }
      if (current === "delivered-to" ||
          current === "x-original-to") {
        return ln.replace(EMAIL_TOKEN_RE, MASKED_RECIPIENT);
      }
      if (current === "received") {
        return ln.replace(
          /(\bfor\s+)(<)?([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})(>)?/gi,
          function (mm, pre, open, addr, close) {
            return pre + (open || "") + MASKED_RECIPIENT +
              (close || "");
          });
      }
      return ln;
    }).join("\n");
    return sweepRecipientMask(out, addresses);
  }

  // evidenceHeaders(a, headerCap): the header block every
  // complaint body and form-evidence builder emits —
  // trimHeaders (ARC / DKIM signature blocks stripped),
  // then the reporter mask unless a.maskRecipient ===
  // false, then the caller's cap. masked is true only when
  // the placeholder actually stands in the emitted text, so
  // the disclosure line is printed exactly when a mask
  // happened.
  function evidenceHeaders(a, headerCap) {
    var th = trimHeaders(String((a && a.fullHeaders) || ""));
    var text = th.text;
    if (a && a.maskRecipient !== false) {
      text = maskRecipientHeaders(text, a.recipient);
    }
    var truncated = false;
    if (headerCap != null && text.length > headerCap) {
      text = text.slice(0, headerCap);
      truncated = true;
    }
    return {
      text: text, stripped: th.stripped,
      truncated: truncated,
      masked: text.indexOf(MASKED_RECIPIENT) !== -1
    };
  }

  // The ingress Received line, quoted on its own in the
  // facts blocks and in the key-headers fallbacks — it can
  // carry a "for <recipient>" clause of its own, so the
  // mask applies to it too.
  function ingressLine(a) {
    if (!a || !a.ingressReceived ||
        a.maskRecipient === false) {
      return a ? a.ingressReceived : null;
    }
    return maskRecipientHeaders(
      "Received: " + a.ingressReceived, a.recipient)
      .replace(/^Received: /, "");
  }

  // The do-not-forward notice (v1.0.137). Deliberate
  // legalese at Michael's direction — officious, formal,
  // lawyer-toned — because the audience is a desk clerk
  // deciding whether to forward the complaint to the
  // customer it names. It asserts no statute and invents
  // no law: the GDPR sentence is hedged "where applicable"
  // and the privacy-policy sentence is a request aimed at
  // the desk's own published policy, which binds every
  // desk. The GDPR / own-policy sentence OPENS the block
  // (Michael's placement call); the non-disclosure
  // substance follows. The closing carve-out keeps it
  // honest: disclosures the law requires of the desk are
  // not the target. Carried by the complaints a host or
  // provider desk receives — the network-host complaint
  // (including the Microsoft account report), the website
  // host complaint, the link / payload host complaint and
  // the account complaint. v1.0.138 (1.0.90 RC07): it
  // rides the registrar complaints as well (the sender
  // and payload builders — Michael's reversal of the
  // RC06 scope call: registrars forward complaints to
  // registrants as routinely as hosts forward to
  // customers), and the CleanDNS complaint's description
  // (the "cleandnsDescription" slice in
  // buildFormFieldEvidence). The registrar FORM kits'
  // field-capped facts blocks still do not carry it —
  // the July Name / Wanshang short evidence is capped
  // at the lane's descriptionCap, which the notice
  // alone would burst.
  var DO_NOT_FORWARD_NOTICE =
    "NOTICE REGARDING DISCLOSURE OF THE REPORTING " +
    "PARTY'S INFORMATION\n\n" +
    "You are respectfully requested to be cognizant, in " +
    "the handling and any onward transmission of this " +
    "complaint, of the reporting party's email address " +
    "and other identifying particulars, and to ensure " +
    "that your practices in that regard do not " +
    "contravene the General Data Protection Regulation, " +
    "where applicable, or your own published privacy " +
    "policy. This complaint, and the identifying " +
    "information of the reporting party contained in " +
    "it, are submitted in confidence and solely for the " +
    "purposes of abuse investigation and remediation. " +
    "You are not authorized to disclose, forward, or " +
    "otherwise make available the reporting party's " +
    "email address, or any other particular identifying " +
    "the reporting party, to the subject of this " +
    "complaint, to any customer of yours, or to any " +
    "other third party. The technical evidence " +
    "accompanying this complaint, including the message " +
    "headers in the form in which they are included " +
    "herein, may be used, reproduced, and transmitted " +
    "to the extent reasonably necessary for the " +
    "investigation and remediation of the reported " +
    "abuse. Nothing in this notice shall be construed " +
    "to limit any disclosure required of you by " +
    "applicable law or by lawful process.";

  function pushDoNotForward(L) {
    DO_NOT_FORWARD_NOTICE.split("\n").forEach(function (ln) {
      L.push(ln);
    });
  }

  function trimHeaders(raw) {
    var lines = String(raw || "").split(/\r?\n/);
    var out = [];
    var dropping = false, stripped = false;
    lines.forEach(function (ln) {
      if (/^[ \t]/.test(ln)) {           // folded continuation line
        if (!dropping) out.push(ln);
        return;
      }
      var m = ln.match(/^([A-Za-z0-9-]+):/);
      if (m && SIGNATURE_HEADERS[m[1].toLowerCase()]) {
        dropping = true; stripped = true;
        return;
      }
      dropping = false;
      out.push(ln);
    });
    return { text: out.join("\n"), stripped: stripped };
  }

  // Some sending IPs carry placeholder reverse DNS — the classic being
  // "undefined.hostname.localhost", seen live on the Anthem EFT phish
  // (103.244.33.253, Oct 20 2026). Printing the junk verbatim makes the
  // complaint itself look broken to the abuse desk reading it, so
  // placeholders collapse to a plain statement that there is no real
  // record. Display-only: a.host keeps the raw PTR value because the
  // whitelist / provider logic upstream keys off it.
  function displayHost(host) {
    var raw = String(host || "").trim().replace(/\.$/, "");
    var h = raw.toLowerCase();
    if (!h || h === "unknown" || h === "localhost" ||
        h.endsWith(".localhost") || h.indexOf("undefined") === 0) {
      return "no valid reverse DNS record";
    }
    return raw;
  }

  // fitForCompose fits the MAIL complaint, whose desk account
  // comes from the analysis. The website and registrar lanes
  // carry their own {to, subject, body}, so they need the same
  // length logic against an arbitrary complaint: direct when
  // the compose URL fits the budget, else paste mode (the URL
  // carries only the paste note; the caller copies the full
  // text). plan.complaint keeps the FULL complaint in both
  // modes — the caller renders the textarea from it and the
  // user reads exactly what will be sent.
  function fitGivenComplaint(acct, complaint) {
    if (!complaint || !complaint.to) return null;
    var full = composeUrl(acct, complaint);
    if (full.length <= COMPOSE_URL_BUDGET) {
      return { mode: "direct", complaint: complaint, url: full };
    }
    return {
      mode: "paste",
      complaint: complaint,
      url: composeUrl(acct, complaint, PASTE_NOTE)
    };
  }

  // --- v1.0.97 (the Gmail build's 1.0.90 RC04):
  // the SENDING ACCOUNT'S
  // PROVIDER lane (Michael's headline catch in his RC03
  // live test, Dec 20 2026) ---
  // The Microsoft case above is one provider family with
  // one published desk. The general case has no lane at
  // all: a scam sent by a GENUINE account at an ordinary
  // mail provider — an ISP's subscriber mailbox, a small
  // host's account — gets only the origin-IP host lane,
  // which accuses the network the sender connected FROM.
  // The worked example (Dec 20 2026): kumamoto@iris.
  // eonet.ne.jp, a real account at eo (OPTAGE's ISP mail
  // service in Kansai), sent a $50M "Mrs. Zelenska"
  // investment pitch. SPF, DKIM and DMARC all pass, the
  // DKIM signature is the From domain's own — the account
  // is real and is itself the offender. The panel offered
  // a complaint to Zenlayer (the rented Japan-edge
  // address the sender connected from, 156.59.29.71) and
  // nothing aimed at the account's own provider. The IP
  // complaint is legitimate but cannot stop the account:
  // it can send again from any network tomorrow.
  //
  // The lane built here sits BESIDE the IP lane: a
  // complaint to the From domain's mail provider, aimed
  // at the ACCOUNT. Trigger (all must hold):
  //   - SPF, DKIM and DMARC all pass (a.authAllPass) AND
  //     the DKIM pass is ALIGNED for the From domain
  //     (a.dkimAligned) — the cryptographic proof the
  //     account's own provider sent it, not a forgery;
  //   - NOT the Microsoft tenant case (its dispatch in
  //     buildComplaint owns that family);
  //   - NOT the big-mailbox-provider skip path
  //     (a.skipComplaint): Gmail/Outlook/Yahoo-sent mail
  //     keeps the providerAdvice path — no second lane
  //     accusing a pool operator of holding one account
  //     among millions.
  // The desk is resolved by traceSenderDomain (the
  // provider identity lives in the From domain's MX
  // records): first a small table of providers whose
  // published abuse desk is verified, then the MX host's
  // own RDAP abuse contact — unless that contact is a
  // REGISTRY's desk (a registry cannot act on an ISP's
  // account, so it is no desk at all). No resolvable desk
  // -> no email lane; the panel names the provider in a
  // Blocked-lanes note instead. And when the resolved
  // desk IS the mail lane's own abuse contact, the lane
  // is suppressed: one desk, one complaint (the standing
  // rule traceSenderDomain already applies to the
  // website lane).
  function isAccountProviderCase(a) {
    if (!a || !a.senderDomain) return false;
    if (!(a.authAllPass || authAllPass(a.authResults))) {
      return false;
    }
    if (!a.dkimAligned) return false;
    if (isMsAccountCase(a)) return false;
    if (a.skipComplaint) return false;
    return true;
  }

  // Providers whose published abuse desk is verified —
  // the same hardcoded-desk pattern as MS_PHISH_DESK and
  // providerAdvice's Apple desk. One entry today:
  //   OPTAGE (eo): the xspmail.jp platform operates the
  //   subscriber mail domains under eonet.ne.jp (e.g.
  //   iris.eonet.ne.jp, whose MX is kopt-mx.xspmail.jp).
  //   OPTAGE's own JPNIC block records (AS17511) carry
  //   the remark "Email address for spam or abuse
  //   complaints: abuse@optage.co.jp" — the desk is the
  //   company's published one, not a guess (verified
  //   Dec 20 2026).
  var ACCOUNT_PROVIDER_DESKS = [
    { keys: ["xspmail.jp", "eonet.ne.jp", "optage.co.jp"],
      name: "OPTAGE (eo)", desk: "abuse@optage.co.jp" }
  ];

  // Abuse addresses that belong to a REGISTRY, not an
  // operator: an MX host whose IP sits in a registry's
  // own block (the generic JPNIC block over OPTAGE's
  // mail range reads hostmaster@nic.ad.jp) yields the
  // registry's desk, which cannot act on an account.
  // Such a contact is treated as no desk.
  var REGISTRY_ABUSE_DOMAINS = ["nic.ad.jp", "jprs.jp",
    "apnic.net", "arin.net", "ripe.net", "lacnic.net",
    "afrinic.net", "iana.org"];

  // Resolve the account provider behind a From domain,
  // from its MX hosts (the full From domain's hosts
  // first — a subdomain's own MX names its platform —
  // then the registrable domain's). Resolves
  // { name, desk, providerDomain, source } — desk null
  // when no usable abuse address exists; source is
  // "published" (the verified table), "rdap" (the MX
  // host's network record), or null. Never rejects.
  function accountProviderTrace(domain, domainRg, mxHosts) {
    var hosts = (mxHosts || []).filter(function (hh) {
      return !!hh;
    });
    var hostRgs = [];
    hosts.forEach(function (hh) {
      var rg = registrableDomain(hh);
      if (rg && hostRgs.indexOf(rg) === -1) hostRgs.push(rg);
    });
    var providerDomain = hostRgs.length === 1
      ? hostRgs[0] : (domainRg || hostRgs[0] || null);
    var cand = hostRgs.slice();
    [domain, domainRg].forEach(function (d) {
      if (d && cand.indexOf(d) === -1) cand.push(d);
    });
    for (var i = 0; i < ACCOUNT_PROVIDER_DESKS.length; i++) {
      var entry = ACCOUNT_PROVIDER_DESKS[i];
      var hit = entry.keys.some(function (k) {
        return cand.indexOf(k) !== -1;
      });
      if (hit) {
        return Promise.resolve({
          name: entry.name, desk: entry.desk,
          providerDomain: providerDomain,
          source: "published"
        });
      }
    }
    var noDesk = {
      name: providerDomain, desk: null,
      providerDomain: providerDomain, source: null
    };
    if (!hosts.length || !providerDomain) {
      return Promise.resolve(providerDomain ? noDesk : null);
    }
    return websiteIpFor(hosts[0]).then(function (ip) {
      if (!ip) return noDesk;
      return rdapLookup(ip).then(function (rdap) {
        var abuse = rdap ? extractAbuse(rdap) : null;
        if (abuse) {
          var ad = String(abuse).split("@").pop()
            .toLowerCase().replace(/\.$/, "");
          if (REGISTRY_ABUSE_DOMAINS.indexOf(ad) !== -1) {
            abuse = null; // a registry's desk: no desk
          }
        }
        return {
          name: (rdap ? extractOrg(rdap) : null) ||
            providerDomain,
          desk: abuse || null,
          providerDomain: providerDomain,
          source: abuse ? "rdap" : null
        };
      });
    }).catch(function () { return noDesk; });
  }

  // The ACCOUNT complaint: same {to, subject, body} shape
  // as the other builders, addressed to the provider's
  // abuse desk. Its ask is the account ask — investigate
  // THIS account — and it says plainly why the sending
  // network is not the target: the account can send from
  // any network, so an IP complaint cannot stop it.
  // Null when the case doesn't fire, no provider/desk
  // resolved, no traced origin IP, or the desk is the
  // mail lane's own contact (one desk, one complaint).
  function buildAccountComplaint(a, opts) {
    opts = opts || {};
    if (!a || !isAccountProviderCase(a)) return null;
    var prov = a.accountProvider;
    if (!prov || !prov.desk) return null;
    if (!a.ip) return null;
    if (a.abuse && String(prov.desk).toLowerCase() ===
        String(a.abuse).toLowerCase()) return null;
    var account = senderEmail(a.from) || a.from || "unknown";
    var domain = (String(account).match(/@([\w.-]+)/) || [])[1] ||
      a.senderDomain || "unknown";
    var auth = a.authResults || {};
    function av(k) { return auth[k] ? String(auth[k]) : "unknown"; }
    var L = [];
    L.push("Hello Abuse Team,");
    L.push("");
    pushDoNotForward(L);
    L.push("");
    L.push("I received a scam / spam message sent by a real " +
      "account on your mail service. I am reporting the " +
      "account itself.");
    L.push("");
    L.push("  Sender account: " + account);
    L.push("  Subject:        " + (a.subject || "unknown"));
    L.push("  Date received:  " + (effectiveDate(a) || "unknown"));
    L.push("  Mail provider:  " +
      (prov.name || prov.providerDomain || "unknown") +
      " \u2014 the service that holds this account");
    L.push("  Authentication: SPF " + av("spf") + ", DKIM " +
      av("dkim") + ", DMARC " + av("dmarc") + " for " +
      domain + " \u2014 a live account at your service sent " +
      "this, not a spoofed address.");
    L.push("  Sending server: " +
      displayHost(a.host || a.sendingServer || "unknown"));
    L.push("  Source IP:      " + a.ip +
      (a.org ? " (" + a.org + ")" : "") +
      " \u2014 the network the sender connected from. That " +
      "network is being reported separately; it does not " +
      "hold the account.");
    if (a.urls && a.urls.length) {
      L.push("  Links in message (defanged so spam filters don't eat this report \u2014 read hxxps as https and [.] as .):");
      a.urls.slice(0, 10).forEach(function (u) {
        L.push("    - " + defangUrl(u));
      });
    }
    L.push("");
    var prsA = priorReportSection(a.priorReports);
    if (prsA) { L.push(prsA); L.push(""); }
    L.push("The account itself is the offender. It can send " +
      "again from any network, so action against the " +
      "sending address cannot stop it. Please investigate " +
      "this account and take appropriate action on the " +
      "account.");
    L.push("");
    complaintEvidenceTail(L, a, opts);
    L.push("Thank you.");
    return {
      to: prov.desk,
      subject: "Account abuse report: " + account,
      body: L.join("\n")
    };
  }

  // v1.0.135 (RC04), item 3: the two-lane explanation.
  // When the IP lane and the account lane point at
  // unrelated companies (Zenlayer vs OPTAGE in the worked
  // example), Michael was left asking how the two fit.
  // Each lane got ONE role line saying what it accuses,
  // in the same spirit as the payload rows' role lines
  // (RC02): the IP line names the network the message was
  // sent from; the account line named the service holding
  // the account. Null unless both lanes stand — a lone
  // lane accuses one thing and needs no explanation.
  // v1.0.139 (1.0.90 RC08): Michael struck the account
  // line as unnecessary — the Account complaint button
  // and its destination say what the lane is. Only the
  // IP line remains; the account lane renders bare.
  function accountPairRoleLines(a) {
    if (!a || !a.accountComplaint || !a.complaint) return null;
    return {
      ip: "Goes to " + (a.org || "the network operator") +
        " \u2014 the network this message was sent from. " +
        "It accuses the sending address, not the account."
    };
  }

  // v1.0.97 (ported from the Gmail build's
  // 1.0.90 RC09): the 12321 lane. 12321 is
  // China's official spam and harmful-content reporting
  // center (12321.cn, under the Ministry of Industry
  // and Information Technology). Its spam-email lane is
  // not a web form: the center's own instructions say
  // to send the original message as an attachment to
  // abuse@12321.cn, and its system reads the sending IP
  // from the attachment and blacklists it. No account,
  // no Chinese phone number, no real-name registration
  // — a reporter outside China can complete it (the
  // feasibility check behind this lane is recorded in
  // gmail-v1090-rc09-report.md). The lane is offered
  // when the trace implicates Chinese infrastructure:
  // a registrar accredited in China (by IANA Registrar
  // ID — see the RC10 note below) for the sender domain
  // or a payload domain, a registrar abuse desk on a
  // .cn address, or a .cn sender / payload domain. The
  // signals are read off records the trace already
  // fetched — the lane adds no network work of its own.
  // The registrar signal no
  // longer reads the registrar's NAME. RC09 matched a
  // marker list of Chinese registrars' trade names; the
  // flagship case broke it on first contact — Verisign
  // RDAP publishes jiuzhicui.com's registrar as "Vantage
  // of Convergence (Chengdu) Technology Co., Ltd.", a
  // name on no list (the ICANN filings call the same
  // registrar Wanshang Yunji). Michael's ruling, Dec 21
  // 2026: drop the name test entirely, no fallback —
  // resolve the registrar's country from its IANA
  // Registrar ID instead. Trade names change;
  // accreditations barely do. A record that carries no
  // IANA ID simply has no registrar signal.
  var CHINA12321_DESK = "abuse@12321.cn";
  // IANA Registrar IDs accredited in China —
  // the 12321 lane's registrar signal. Generated
  // 2026-12-21 by gen-iana-cn-registrars.py from:
  //   IANA, Registrar IDs registry (updated 2026-12-17)
  //     https://www.iana.org/assignments/registrar-ids/registrar-ids.xml
  //   ICANN, List of Accredited Registrars
  //     https://www.icann.org/en/accredited-registrars
  // (3327 accredited registrars listed; 73 with country
  // "China". IANA publishes the ID registry but
  // carries no country; ICANN, which assigns the
  // IDs, publishes the country of accreditation. The
  // generator cross-checks every China-set ID against
  // the IANA registry's Accredited status. "Hong
  // Kong, China" is a separate ICANN country entry
  // and is not in this set — 12321 is the mainland
  // reporting center. Regenerate rather than
  // hand-edit: accreditations change slowly, trade
  // names constantly — that is the point of keying
  // on the ID.)
  var IANA_CN_REGISTRAR_IDS = {
    120: 1, 420: 1, 471: 1, 697: 1, 1331: 1, 1366: 1, 1417: 1,
    1465: 1, 1469: 1, 1470: 1, 1494: 1, 1518: 1, 1525: 1,
    1555: 1, 1556: 1, 1563: 1, 1588: 1, 1599: 1, 1605: 1,
    1608: 1, 1619: 1, 1621: 1, 1640: 1, 1655: 1, 1697: 1,
    1712: 1, 1722: 1, 1723: 1, 1729: 1, 1733: 1, 1734: 1,
    1739: 1, 1904: 1, 1914: 1, 1916: 1, 1925: 1, 2485: 1,
    2805: 1, 2908: 1, 2910: 1, 3225: 1, 3755: 1, 3758: 1,
    3761: 1, 3763: 1, 3771: 1, 3777: 1, 3793: 1, 3813: 1,
    3814: 1, 3821: 1, 3824: 1, 3825: 1, 3831: 1, 3835: 1,
    3847: 1, 3852: 1, 3869: 1, 3890: 1, 3955: 1, 3970: 1,
    4153: 1, 4155: 1, 4157: 1, 4158: 1, 4163: 1, 4317: 1,
    4553: 1, 4583: 1, 4584: 1, 4890: 1, 4895: 1, 4905: 1
  };
  function chinaRegistrarByIanaId(registrarInfo) {
    var id = registrarInfo && registrarInfo.registrarIanaId;
    return !!(id && IANA_CN_REGISTRAR_IDS[id]);
  }
  // One domain's China signals, from its registrar
  // record and its own suffix. Returns a plain reason
  // string, or null when the domain shows none.
  function chinaSignalFor(registrarInfo, domain) {
    var ri = registrarInfo || {};
    var d = String(domain || "").toLowerCase()
      .replace(/\.$/, "");
    if (chinaRegistrarByIanaId(ri)) {
      return "its registrar" +
        (ri.registrar ? " (" + ri.registrar + ")" : "") +
        " is accredited in China (IANA Registrar ID " +
        ri.registrarIanaId + ")";
    }
    var deskHost = (String(ri.registrarAbuse || "")
      .match(/@([\w.-]+)/) || [])[1] || "";
    if (/\.cn$/i.test(deskHost)) {
      return "its registrar's abuse desk (" +
        ri.registrarAbuse + ") is a Chinese (.cn) address";
    }
    if (/\.cn$/i.test(d)) {
      return "it is a .cn domain";
    }
    return null;
  }
  // The lane's case: the first China signal found, in
  // trace order — sender domain first, then payload
  // domains. { domain, reason } or null.
  function china12321Case(a) {
    if (!a) return null;
    var sd = a.senderDomain || "";
    if (!sd) {
      sd = (senderEmail(a.from).match(/@([\w.-]+)/) ||
        [])[1] || "";
    }
    var s = chinaSignalFor(a.registrarInfo, sd);
    if (s) return { domain: sd, reason: s };
    var pds = a.payloadDomains || [];
    for (var i = 0; i < pds.length; i++) {
      var pd = pds[i] || {};
      var pdHost = String(pd.domain || pd.host || "")
        .toLowerCase();
      var ps = chinaSignalFor(pd.registrarInfo, pdHost);
      if (ps) return { domain: pdHost, reason: ps };
    }
    return null;
  }
  // The covering note for the 12321 email. The evidence
  // itself rides as the attached original message —
  // that attachment is what 12321's system processes —
  // so the body carries the facts and the do-not-
  // forward notice, not a second copy of the sample.
  function build12321Complaint(a) {
    var kase = china12321Case(a);
    if (!kase || !a || !a.ip) return null;
    var account = senderEmail(a.from) || a.from || "unknown";
    var L = [];
    L.push("Hello 12321 Reporting Center,");
    L.push("");
    pushDoNotForward(L);
    L.push("");
    L.push("I am reporting a spam / scam email. The " +
      "original message is attached in full, with its " +
      "headers, as your instructions request.");
    L.push("");
    L.push("  Sender:         " + account);
    L.push("  Subject:        " + (a.subject || "unknown"));
    L.push("  Date received:  " + (effectiveDate(a) || "unknown"));
    L.push("  Source IP:      " + a.ip +
      (a.org ? " (" + a.org + ")" : ""));
    L.push("  Reported domain: " + (kase.domain || "unknown") +
      " \u2014 " + kase.reason + ".");
    if (a.urls && a.urls.length) {
      L.push("  Links in message (defanged \u2014 read " +
        "hxxps as https and [.] as .):");
      a.urls.slice(0, 10).forEach(function (u) {
        L.push("    - " + defangUrl(u));
      });
    }
    L.push("");
    L.push("Please add the sending IP to your blacklist " +
      "and take appropriate action.");
    L.push("");
    L.push("Thank you.");
    return {
      to: CHINA12321_DESK,
      subject: "Spam report: " + account + " (" + a.ip + ")",
      body: L.join("\n")
    };
  }

  function buildComplaint(a, opts) {
    opts = opts || {};
    var headerCap = opts.headerCap != null ? opts.headerCap : 8000;
    var bodyCap = opts.bodyCap != null ? opts.bodyCap : 4000;
    // v1.0.67: the Microsoft tenant-account case switches THIS
    // lane's target and body — same Report Abuse lane, same
    // review-first compose flow, no separate lane. It fires
    // before the skipComplaint / abuse-contact guards because
    // the whole point is that there is no usable host complaint
    // for a shared-pool IP: the report goes to Microsoft's
    // phishing desk about the account instead. A traced IP is
    // still required — no origin, no account report.
    if (a && a.ip && (a.msAccountReport || isMsAccountCase(a))) {
      return buildMsAccountReport(a, opts);
    }
    if (a.skipComplaint || !a.ip || !a.abuse) return null;
    var L = [];
    L.push("Hello Abuse Team,");
    L.push("");
    pushDoNotForward(L);
    L.push("");
    L.push("I received spam originating from your network:");
    L.push("");
    L.push("  Source IP:      " + a.ip);
    L.push("  Server name:    " + displayHost(a.host));
    L.push("  Claimed sender: " + (a.from || "unknown"));
    L.push("  Subject:        " + (a.subject || "unknown"));
    L.push("  Date received:  " + (effectiveDate(a) || "unknown"));
    if (a.urls && a.urls.length) {
      L.push("  Links in message (defanged so spam filters don't eat this complaint — read hxxps as https and [.] as .):");
      a.urls.slice(0, 10).forEach(function (u) { L.push("    - " + maskRecipientSample(defangUrl(u), a)); });
    }
    L.push("");
    var prsC = priorReportSection(a.priorReports);
    if (prsC) { L.push(prsC); L.push(""); }
    // v1.0.97 (the Gmail build's RC04): the Reply-To
    // spoof line, spliced here too (buildComplaint
    // inlines its headers instead of riding
    // complaintEvidenceTail).
    var rtLineC = replyToSpoofLine(a);
    if (rtLineC) { L.push(rtLineC); L.push(""); }
    if (a.fullHeaders) {
      // Desks (AWS Trust & Safety explicitly) bounce complaints that
      // offer headers "on request" — attach the full block: it is
      // evidence. Two trims keep it shippable: signature blocks are
      // stripped (trimHeaders, above), and the result is capped so a
      // pathological header block can't bloat the complaint past
      // usability.
      var th = evidenceHeaders(a);
      var fh = th.text;
      var truncated = fh.length > headerCap;
      if (truncated) fh = fh.slice(0, headerCap);
      L.push("Full headers (plain text, as received):");
      fh.split("\n").forEach(function (ln) { L.push("  " + ln); });
      if (th.stripped) L.push("  [ARC/DKIM signature blocks omitted — routing and authentication headers are complete]");
      if (truncated) L.push("  [headers truncated at " + headerCap + " characters]");
    if (th.masked) L.push("  [" + MASK_DISCLOSURE_LINE + "]");
      L.push("");
    } else {
      L.push("Key headers as evidence:");
      L.push("  Message-ID: " + (a.messageId || "unknown"));
      if (a.ingressReceived) L.push("  " + ingressLine(a));
      L.push("");
    }
    if (a.bodyText && bodyCap > 0) {
      var bt = maskRecipientSample(defangText(stripBinaryMimeParts(
        String(a.bodyText)).slice(0, bodyCap)), a);
      L.push("Message body (plain text, links defanged so spam filters don't eat this complaint — read hxxps as https and [.] as .):");
      bt.split("\n").forEach(function (ln) { L.push("  " + ln); });
      L.push("");
    }
    L.push("Please investigate the account or customer responsible and take appropriate action. Thank you.");
    L.push("");
    L.push("@SeraphSheriff");
    return {
      to: a.abuse,
      subject: "Network abuse complaint — spam from " + a.ip,
      body: L.join("\n")
    };
  }

  // Render a header date as a UTC stamp for the form-evidence
  // block ("Wed, 28 Oct 2026 09:27:25 UTC"). Unparseable input
  // passes through raw — a form reviewer can still read it.
  function utcStamp(s) {
    var raw = String(s || "").trim();
    if (!raw) return "unknown";
    var d = new Date(raw);
    if (!isNaN(d.getTime())) return d.toUTCString().replace("GMT", "UTC");
    return raw;
  }

  // Form-kit evidence (v1.0.64): some hosts act ONLY on reports
  // filed through their own abuse form — the hyperscaler clouds
  // (a.hyperscaler) and OVHcloud. An emailed complaint to those
  // desks is deflected to the form anyway, so for those panels
  // buildComplaint's email is never shown; instead the user
  // gets ONE paste-ready evidence block for the form's
  // details/description field: a summary paragraph, the labeled
  // facts the forms ask for, and the full headers with the same
  // trimHeaders treatment the emailed complaint gets (signature
  // blocks stripped, capped), so the paste stays shippable.
  // Returns the block text, or null when there is no traced IP
  // to report.
  //
  // v1.0.69: opts.mirrorComplaint (the Azure/MSRC kit) adds the
  // two labeled facts the emailed complaint carries that the
  // standard block omits — the server name and the defanged
  // links (same slice cap of 10, same defangUrl) — so the block
  // mirrors the complaint's evidence. The headers treatment is
  // unchanged (trimHeaders, same 8000 cap). Default off: the
  // other form kits' blocks stay byte-identical to before.
  // v1.0.70: the block's paste target is the MSRC form's
  // Additional information box (15,000-character cap), reached
  // as the azure kit's "additionalInfo" field slice.
  function buildFormEvidence(a, opts) {
    opts = opts || {};
    var headerCap = opts.headerCap != null ? opts.headerCap : 8000;
    if (!a || !a.ip) return null;
    var L = [];
    L.push("I received a spam/phishing message originating from " +
      "your network. It was sent from IP address " + a.ip +
      (a.org ? " (registered to " + a.org + ")" : "") +
      " and received on " + utcStamp(effectiveDate(a)) + ". " +
      "Please investigate the account or customer responsible " +
      "and take appropriate action. The message details and " +
      "full headers follow as evidence.");
    L.push("");
    L.push("Source IP: " + a.ip);
    if (opts.mirrorComplaint) L.push("Server: " + displayHost(a.host));
    L.push("Date/time (UTC): " + utcStamp(effectiveDate(a)));
    L.push("From: " + (a.from || "unknown"));
    L.push("Subject: " + (a.subject || "unknown"));
    if (a.ingressReceived) L.push("Received: " + ingressLine(a));
    if (opts.mirrorComplaint && a.urls && a.urls.length) {
      L.push("Links in message (defanged \u2014 read hxxps as https and [.] as .):");
      a.urls.slice(0, 10).forEach(function (u) { L.push("  - " + defangUrl(u)); });
    }
    L.push("");
    if (a.fullHeaders) {
      var th = evidenceHeaders(a);
      var fh = th.text;
      var truncated = fh.length > headerCap;
      if (truncated) fh = fh.slice(0, headerCap);
      L.push("Full headers (plain text, as received):");
      fh.split("\n").forEach(function (ln) { L.push(ln); });
      if (th.stripped) L.push("[ARC/DKIM signature blocks omitted — routing and authentication headers are complete]");
      if (truncated) L.push("[headers truncated at " + headerCap + " characters]");
    if (th.masked) L.push("[" + MASK_DISCLOSURE_LINE + "]");
    } else if (a.ingressReceived) {
      L.push("Key headers as evidence:");
      L.push("  Message-ID: " + (a.messageId || "unknown"));
      L.push("  Received: " + ingressLine(a));
    }
    return L.join("\n");
  }

  // Per-field form evidence (v1.0.69, combined build): the
  // Google Cloud / AWS / OVHcloud abuse forms do NOT share one
  // shape — each splits the report across its own boxes
  // (verified against the live forms and the providers' own
  // reporting docs, 2026-11-02). One paste block fits none
  // of them: Google caps its "Abuse details" box at 1,000
  // characters and takes the headers as an uploaded log file
  // instead; AWS asks for the incident as log-style lines
  // (source IP, ISO date/time, time zone) plus log extracts;
  // OVHcloud asks for a location (IP or URL), a description it
  // forwards to the service owner, and logs/technical elements
  // separately. v1.0.70: the MSRC form joins them — Michael
  // filed it by hand and screenshotted both of its steps
  // (2026-11-02): a Contact Information step whose Additional
  // information box caps at 15,000 characters (the v1.0.69
  // mirror-complaint block fits it, and stays as that box's
  // paste), then a Report Details step with Incident date /
  // time / Time zone pickers, a Source IP box of its own, and
  // a Report notes box capped at 2,000 characters. So the
  // panel's form kits declare their
  // form's fields (content.js HYPER_FORM_HINTS `fields`) and
  // each field's Copy button carries the slice built here,
  // keyed by the field's `copy` name:
  //   "ip"            the bare source IP (a location/IP box)
  //   "date"          the message day, ISO YYYY-MM-DD (a date box)
  //   "urls"          the message's URLs, one per line, RAW —
  //                   a dedicated URL box is where the desk
  //                   needs the literal addresses (same call as
  //                   the Safe Browsing lane's URL box), cap 10
  //   "googleDetails" the facts sized for Google's 1,000-char
  //                   details box: summary, IP, From/Subject,
  //                   defanged links that fit; headers are NOT
  //                   here — they ride the logs upload instead
  //   "awsIncident"   AWS's incident lines: type, ISO 8601
  //                   date/time, time zone (UTC), source IP,
  //                   claimed sender, subject
  //   "logs"          the log slice: the ingress Received line
  //                   plus the full headers (trimHeaders, the
  //                   usual 8000 cap) — an email's log extract
  //   "description"   a facts-only narrative for OVHcloud's
  //                   description box: what arrived, from
  //                   where, when, the defanged links, a body
  //                   excerpt; no headers (the logs field
  //                   carries them) and no reporter identity —
  //                   OVHcloud transfers the description to the
  //                   service owner, so it is facts only
  //   "incidentStamp" (v1.0.70) the message's received moment
  //                   presented for the MSRC form's Incident
  //                   date / time / Time zone pickers: the day
  //                   and the HH:MM in UTC, plus the compact
  //                   full stamp; null when the date won't
  //                   parse (the panel skips the step)
  //   "additionalInfo" (v1.0.70) the MSRC form's Additional
  //                   information box (Contact Information
  //                   step, 15,000-character cap): the full
  //                   details block — buildFormEvidence with
  //                   opts.mirrorComplaint, the v1.0.69 block,
  //                   kept and retargeted at the box it
  //                   actually fits (Michael pasted it there
  //                   by hand: ~9,200 of 15,000 used)
  //   "msrcNotes"     (v1.0.70) the MSRC form's Report notes
  //                   text (Report Details step), built to a
  //                   HARD 2,000-character cap (the box's own
  //                   limit): the narrative (an Azure-rented
  //                   computer, the account/customer ask),
  //                   From, Subject, source IP, server, date,
  //                   the defanged links (cap 10), and the
  //                   ingress Received line. NO full headers
  //                   — they live in the Additional
  //                   information paste. No reporter identity.
  // Returns the slice text, or null when the slice cannot be
  // built (no traced IP, no URLs for "urls", no headers or
  // Received line for "logs", an unparseable date for "date"
  // or "incidentStamp") — the panel skips a step whose slice
  // is null. Reporter-identity fields are never built here at
  // all: name/email boxes on these forms are the user's own
  // to fill in.
  // v1.0.90: spammer body padding — invisible stuffing
  // (literal &nbsp; / &zwnj; entity runs, zero-width
  // characters) that bulk mail hides in the body to
  // break up content fingerprints. In extracted text it
  // arrives as literal entity strings, and pasted raw
  // into a form box it reads as garbage and crowds out
  // the real text — the owner's Nov 24 2026 live AWS
  // walk filled the header-and-body box with row after
  // row of "&nbsp;&zwnj;". Strip it from BODY text:
  // the entities become a single space, the zero-width
  // characters vanish, and the whitespace runs the
  // removal leaves behind collapse. Headers are never
  // run through this — they stay byte-intact.
  function stripBodyPadding(text) {
    var t = String(text)
      .replace(/&zwnj;/gi, "")
      .replace(/&nbsp;/gi, " ")
      .replace(/[\u200B\u200C\u200D\uFEFF]/g, "");
    t = t.replace(/[ \t]+/g, " ");
    t = t.replace(/ +\n/g, "\n").replace(/\n{3,}/g, "\n\n");
    return t;
  }
  // Strip the binary MIME parts out of a body text before
  // it is inlined as complaint evidence. analyze() decodes
  // a single-part body's transfer encoding, but a
  // multipart body's parts pass through as raw text — part
  // headers, boundaries, and the parts' own base64 — so a
  // template's logo image lands in the complaint as a
  // multi-kilobyte iVBOR… blob that eats the excerpt cap
  // and tells the desk nothing (field case: this port's
  // Dec 4 2026 complaints). The sample a desk needs is
  // the full headers plus the TEXT parts; a part that is
  // not text (an image, an attachment) or that declares
  // base64 transfer encoding collapses to one placeholder
  // line naming it. Part structure lines (boundaries,
  // part headers) survive, so the sample still shows the
  // message was multipart and what it carried. Apply
  // BEFORE the excerpt slice, the same order
  // stripBodyPadding is applied in, or the blob crowds
  // out the readable text it precedes.
  function stripBinaryMimeParts(text) {
    var lines = String(text == null ? "" : text).split("\n");
    var out = [];
    var partType = null;
    var partName = null;
    var partBinary = false;
    var inPartBody = false;
    var omitted = false;
    function resetPart() {
      partType = null; partName = null;
      partBinary = false; inPartBody = false;
      omitted = false;
    }
    for (var i = 0; i < lines.length; i++) {
      var ln = lines[i];
      if (/^--\S/.test(ln)) {          // a MIME boundary
        resetPart();
        out.push(ln);
        continue;
      }
      var ctm = ln.match(/^content-type:\s*([^;\s]+)(.*)$/i);
      if (ctm) {
        partType = ctm[1].toLowerCase();
        var nm = (ctm[2] || "")
          .match(/(?:name|filename)\s*=\s*"?([^";]+)"?/i);
        partName = nm ? nm[1] : null;
        if (!/^text\//.test(partType) &&
            !/^multipart\//.test(partType)) {
          partBinary = true;
        }
        inPartBody = false;
        out.push(ln);
        continue;
      }
      if (/^content-transfer-encoding:\s*base64/i.test(ln)) {
        partBinary = true;
        out.push(ln);
        continue;
      }
      var cim = ln.match(/^content-id:\s*<?([^>\s]+)>?/i);
      if (cim && !partName) partName = cim[1];
      if (ln.trim() === "") {
        // The blank line ends a part's header block; a
        // binary part's body is dropped from here on.
        if (partType) inPartBody = true;
        if (!(partBinary && inPartBody)) out.push(ln);
        continue;
      }
      if (partBinary && inPartBody) {
        if (!omitted) {
          out.push("[binary MIME part omitted: " +
            (partType || "base64 data") +
            (partName ? " (" + partName + ")" : "") +
            " \u2014 binary content is not evidence text]");
          omitted = true;
        }
        continue;
      }
      out.push(ln);
    }
    return out.join("\n");
  }
  function isoDayStamp(s) {
    var d = new Date(String(s || "").trim());
    if (isNaN(d.getTime())) return null;
    return d.toISOString().slice(0, 10);
  }
  function isoFullStamp(s) {
    var d = new Date(String(s || "").trim());
    if (isNaN(d.getTime())) return null;
    return d.toISOString();
  }
  // The display name a From header carries, or null.
  // A leading quoted string IS the name — anything
  // after it is lure tail (the Oct 20 2026 Anthem EFT
  // phish ran "\"Anthem Blue Cross\" colorami.com -
  // Eft Settlement <…>", the brand quoted and the bait
  // hung after it). Otherwise the unquoted text before
  // the address. A bare address names nobody.
  function fromDisplayName(from) {
    var s = String(from || "");
    var qm = s.match(/^\s*"([^"]+)"\s*(?:<[^>]+>\s*)?$/);
    if (qm) return qm[1];
    var ql = s.match(/^\s*"([^"]+)"[^<]*<[^>]+>\s*$/);
    if (ql) return ql[1];
    var um = s.match(/^\s*([^"<@]+?)\s*<[^>]+>\s*$/);
    if (um) return um[1];
    return null;
  }

  // v1.0.109 (RC15, item 4): the brand a display name
  // actually names, cut out of the lure glued onto it.
  // Impersonation spam dresses the name up — "Anthem
  // Blue Cross | colorami.com - Eft Settlement" (the
  // Dec 5 2026 live Netcraft catch: the whole string
  // rode into the Netcraft evidence as the "brand",
  // and the form's extractor harvested the recipient-
  // domain fragment out of it as a second reportable
  // URL). A brand name is the segment before any pipe,
  // and nothing from the first domain-shaped token
  // on — a real brand name contains neither. What is
  // left, if anything, is the brand; a name that was
  // ALL lure (a bare domain wearing a name's clothes)
  // names nobody and yields null.
  function cleanBrandName(name) {
    var n = String(name || "").replace(/\s+/g, " ").trim();
    var pipe = n.indexOf("|");
    if (pipe !== -1) n = n.slice(0, pipe).trim();
    var dm = n.match(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b/i);
    if (dm) n = n.slice(0, dm.index).trim();
    n = n.replace(/[\s\-–—:;,.]+$/, "").trim();
    if (!n || n.indexOf("@") !== -1) return null;
    return n;
  }

  function buildFormFieldEvidence(a, key) {
    if (!a) return null;
    // v1.0.77: two slices that do NOT depend on a traced
    // sending IP, served ahead of the ip guard below —
    // both feed GoDaddy's walked phishing form (see the
    // lane entry in registrarFormLane).
    if (key === "brand") {
      // Who the message CLAIMS to be: the From display
      // name, cleaned of its lure tail (cleanBrandName
      // above) — on an impersonation spam the display
      // name IS the impersonated company, plus whatever
      // the spammer glued onto it. The same derivation
      // as reportfill's FTC claimed-company fill: a
      // bare-address From names nobody and yields null,
      // so the form step is skipped and the box stays
      // the reporter's to fill.
      var bname = cleanBrandName(fromDisplayName(a.from));
      if (!bname) return null;
      if (bname.length < 2 || bname.length > 60) return null;
      return bname;
    }
    if (key === "registrarDescription") {
      // The registrar kit's own standard complaint text
      // (the short evidence the kit's box carries) —
      // GoDaddy's Description of Issue field takes the
      // report in the registrar frame, not the
      // sender-IP frame of the "description" slice.
      return buildRegistrarShortEvidence(a);
    }
    if (key === "cleandnsDescription") {
      // v1.0.97 (the Gmail build's 1.0.90 RC07): the
      // CleanDNS complaint's description — the registrar
      // short evidence with the do-not-forward notice
      // riding on top of it (the lane whose evidence
      // attachment is masked and honestly labeled
      // carries the privacy notice too, on the same
      // terms as the emailed complaints). The notice is
      // NOT folded into buildRegistrarShortEvidence
      // itself: that text is length-capped per lane and
      // the notice alone would burst the cap. The
      // CleanDNS form's Description box states no
      // character limit in the walked map, so the
      // combined text rides whole. Null when the short
      // evidence is null (no registrar record, no
      // complaint to head).
      var cdShort = buildRegistrarShortEvidence(a);
      if (!cdShort) return null;
      return DO_NOT_FORWARD_NOTICE + "\n\n" + cdShort;
    }
    if (key === "payloadUrl") {
      // 1.0.94 (ported from the original extension, its
      // v1.0.112): the ONE address a single-URL form box
      // takes (the Porkbun portal's Offending URL): the
      // message's primary link — the payload/CTA the
      // analysis leads with, furniture skipped, exactly
      // as it appeared (un-defanged; it goes to an abuse
      // desk). Like "brand" it does not depend on a
      // traced sending IP. Null when the message carries
      // no real link, so the form step is skipped and
      // the box stays the reporter's to fill.
      return primaryLink(a);
    }
    if (key === "body") {
      // 1.0.94 (ported from the original extension, its
      // v1.0.112): the message body ALONE, for a form
      // that takes headers and body in separate boxes
      // (the Porkbun portal's phishing form has one box
      // for each). The headersBody slice's body half,
      // standalone: padding stripped BEFORE the slice
      // (the v1.0.90 discipline), links defanged, and
      // the mostly-padding verdict stated in the paste
      // itself when the body was nearly all stuffing.
      // Null when there is no readable body, so the
      // form step is skipped.
      if (!a.bodyText) return null;
      var pbRaw = String(a.bodyText);
      var pbClean = stripBodyPadding(pbRaw);
      if (!pbClean.trim()) return null;
      var pbParts = [maskRecipientSample(defangText(pbClean.slice(0, 2500)), a)];
      if (pbClean.length > 2500) {
        pbParts.push("[body excerpt truncated]");
      }
      var pbVisible = pbClean.replace(/\s+/g, " ").trim();
      if (pbRaw.length >= 200 && pbVisible.length <= 40 &&
          pbVisible.length < pbRaw.length * 0.1) {
        pbParts.push("[The message body was mostly " +
          "invisible padding \u2014 spacing and " +
          "zero-width stuffing, stripped above; the " +
          "headers are the substance of this message.]");
      }
      return pbParts.join("\n");
    }
    if (!a.ip) return null;
    if (key === "ip") return a.ip;
    if (key === "date") return isoDayStamp(effectiveDate(a));
    if (key === "urls") {
      if (!a.urls || !a.urls.length) return null;
      return a.urls.slice(0, 10).join("\n");
    }
    if (key === "googleDetails") {
      var gd = [];
      gd.push("Spam/phishing email received from IP address " + a.ip +
        (a.org ? " (registered to " + a.org + ")" : "") +
        " on " + utcStamp(effectiveDate(a)) + ".");
      gd.push("Source IP: " + a.ip);
      gd.push("From: " + (a.from || "unknown"));
      gd.push("Subject: " + (a.subject || "unknown"));
      if (a.urls && a.urls.length) {
        gd.push("Links in the message (defanged \u2014 read hxxps " +
          "as https and [.] as .):");
        for (var gi = 0; gi < a.urls.length && gi < 10; gi++) {
          var line = "  - " + defangUrl(a.urls[gi]);
          if (gd.join("\n").length + line.length + 1 > 1000) break;
          gd.push(line);
        }
      }
      if (a.fullHeaders) {
        var note = "Full message headers are in the logs file " +
          "attached to this report (Additional logs).";
        if (gd.join("\n").length + note.length + 1 <= 1000) gd.push(note);
      }
      var gout = gd.join("\n");
      return gout.length > 1000 ? gout.slice(0, 1000) : gout;
    }
    if (key === "awsIncident") {
      var aw = [];
      aw.push("Type of abuse: Spam / phishing email");
      aw.push("Date/time of incident (ISO 8601): " +
        (isoFullStamp(effectiveDate(a)) || utcStamp(effectiveDate(a))));
      aw.push("Time zone: UTC");
      aw.push("Source IP address: " + a.ip);
      aw.push("Claimed sender: " + (a.from || "unknown"));
      aw.push("Subject: " + (a.subject || "unknown"));
      return aw.join("\n");
    }
    if (key === "logs") {
      if (!a.fullHeaders && !a.ingressReceived) return null;
      var lg = [];
      if (a.ingressReceived) lg.push("Received: " + ingressLine(a));
      if (a.fullHeaders) {
        var lth = evidenceHeaders(a);
        var lfh = lth.text;
        var ltrunc = lfh.length > 8000;
        if (ltrunc) lfh = lfh.slice(0, 8000);
        if (lg.length) lg.push("");
        lg.push("Full headers (plain text, as received):");
        lfh.split("\n").forEach(function (ln) { lg.push(ln); });
        if (lth.stripped) lg.push("[ARC/DKIM signature blocks omitted \u2014 routing and authentication headers are complete]");
        if (ltrunc) lg.push("[headers truncated at 8000 characters]");
    if (lth.masked) lg.push("[" + MASK_DISCLOSURE_LINE + "]");
      } else {
        lg.push("Message-ID: " + (a.messageId || "unknown"));
      }
      return lg.join("\n");
    }
    if (key === "description") {
      var de = [];
      de.push("I received a spam/phishing message originating from " +
        "your network. It was sent from IP address " + a.ip +
        (a.org ? " (registered to " + a.org + ")" : "") +
        " and received on " + utcStamp(effectiveDate(a)) + ". " +
        "Please investigate the account or customer responsible " +
        "and take appropriate action. The message details follow " +
        "as evidence.");
      de.push("");
      de.push("Source IP: " + a.ip);
      de.push("Server: " + displayHost(a.host));
      de.push("Date/time (UTC): " + utcStamp(effectiveDate(a)));
      de.push("From: " + (a.from || "unknown"));
      de.push("Subject: " + (a.subject || "unknown"));
      if (a.ingressReceived) de.push("Received: " + ingressLine(a));
      if (a.urls && a.urls.length) {
        de.push("Links in message (defanged \u2014 read hxxps as " +
          "https and [.] as .):");
        a.urls.slice(0, 10).forEach(function (u) {
          de.push("  - " + defangUrl(u));
        });
      }
      var dout = de.join("\n");
      if (a.bodyText) {
        var btHead = "\n\nMessage body (plain text, links defanged):\n";
        var room = 4000 - dout.length - btHead.length - 40;
        if (room > 0) {
          // v1.0.91: the same padding strip the
          // headersBody slice got in v1.0.90. RC01
          // cleaned that slice only, and the owner's
          // live retest filled the AWS Comments box
          // (this slice) with the &nbsp;/&zwnj; rows
          // instead. Clean BEFORE the slice, so the
          // stuffing can't crowd out the readable
          // excerpt; the facts block above is built
          // from traced fields and is never touched.
          var dbt = maskRecipientSample(defangText(
            stripBodyPadding(stripBinaryMimeParts(
              String(a.bodyText)))), a);
          var cut = dbt.length > room;
          dout += btHead + dbt.slice(0, room) +
            (cut ? "\n[body excerpt truncated]" : "");
        }
      }
      if (dout.length > 4000) {
        dout = dout.slice(0, 4000 - 40) + "\n[description truncated]";
      }
      return dout;
    }
    if (key === "incidentStamp") {
      var isd = new Date(effectiveDate(a));
      if (isNaN(isd.getTime())) return null;
      var iIso = isd.toISOString();
      return "Date: " + iIso.slice(0, 10) + " \u00B7 Time: " +
        iIso.slice(11, 16) + " UTC\n" +
        "Full stamp (UTC): " +
        iIso.slice(0, 19).replace("T", " ") + " UTC \u2014 in " +
        "the form\u2019s Time zone box, pick UTC/GMT if offered.";
    }
    if (key === "additionalInfo") {
      // The full details block (the v1.0.69 mirror block),
      // retargeted: the MSRC form's Additional information
      // box caps at 15,000 characters and the block fits it
      // (its headers are already capped at 8,000 by
      // buildFormEvidence). Null propagates: no traced IP,
      // no block, step skipped.
      return buildFormEvidence(a, { mirrorComplaint: true });
    }
    if (key === "msrcNotes") {
      // HARD cap: the MSRC Report notes box stops at 2,000
      // characters (live counter on the form, 2026-11-02).
      // The SHORT slice: narrative + facts + defanged links
      // + the ingress Received line. NO full headers — they
      // live in the Additional information paste above. If a
      // pathological From/Subject/links set still overflows,
      // link lines drop from the end before anything else
      // gives; the final slice is the belt-and-braces guard.
      var NOTE_CAP = 2000;
      var mn = [];
      mn.push("Spam/phishing email sent from a computer rented " +
        "on Microsoft Azure. It was sent from IP address " +
        a.ip + (a.org ? " (registered to " + a.org + ")" : "") +
        " and received on " + utcStamp(effectiveDate(a)) + ". " +
        "Please investigate the account or customer " +
        "responsible and take appropriate action. Full " +
        "headers are in the Additional information field of " +
        "this report.");
      mn.push("");
      mn.push("From: " + (a.from || "unknown"));
      mn.push("Subject: " + (a.subject || "unknown"));
      mn.push("Source IP: " + a.ip);
      mn.push("Server: " + displayHost(a.host));
      mn.push("Date/time (UTC): " + utcStamp(effectiveDate(a)));
      if (a.ingressReceived) mn.push("Received: " + ingressLine(a));
      if (a.urls && a.urls.length) {
        mn.push("Links in message (defanged \u2014 read hxxps " +
          "as https and [.] as .):");
        var mLinks = a.urls.slice(0, 10).map(function (u) {
          return "  - " + defangUrl(u);
        });
        while (mLinks.length &&
          mn.join("\n").length + 1 +
            mLinks.join("\n").length > NOTE_CAP) {
          mLinks.pop();
        }
        mLinks.forEach(function (l) { mn.push(l); });
      }
      var mout = mn.join("\n");
      return mout.length > NOTE_CAP ? mout.slice(0, NOTE_CAP) : mout;
    }
    if (key === "headersBody") {
      // v1.0.73 (queued-guided-form-fields.md): the AWS
      // form's "Complete email header and body" box on the
      // LINK-host report — the whole message in one paste:
      // headers first (trimmed the way the logs slice trims
      // them), then the defanged body. Either half alone
      // still builds the slice; neither means no step.
      if (!a.fullHeaders && !a.bodyText) return null;
      var hb = [];
      if (a.fullHeaders) {
        var hth = evidenceHeaders(a);
        var hfh = hth.text;
        var htrunc = hfh.length > 8000;
        if (htrunc) hfh = hfh.slice(0, 8000);
        hb.push("Full headers (plain text, as received):");
        hfh.split("\n").forEach(function (ln) { hb.push(ln); });
        if (hth.stripped) hb.push("[ARC/DKIM signature blocks " +
          "omitted \u2014 routing and authentication headers " +
          "are complete]");
        if (htrunc) hb.push("[headers truncated at 8000 characters]");
    if (hth.masked) hb.push("[" + MASK_DISCLOSURE_LINE + "]");
      }
      if (a.bodyText) {
        if (hb.length) hb.push("");
        hb.push("Message body (plain text, links defanged):");
        // v1.0.90: clean the padding BEFORE the slice —
        // slicing the raw body first would hand the box
        // 2,500 characters of stuffing on a padded
        // message and none of the readable text.
        var rawBody = String(a.bodyText);
        var cleanBody = stripBodyPadding(
          stripBinaryMimeParts(rawBody));
        hb.push(maskRecipientSample(defangText(cleanBody.slice(0, 2500)), a));
        if (cleanBody.length > 2500) {
          hb.push("[body excerpt truncated]");
        }
        // A body that was nearly all padding is a
        // failed body: say so in the payload itself, so
        // the desk reading it knows the headers are the
        // substance. reportfill's AWS pane greps this
        // same "mostly invisible padding" phrase to say
        // it in its status lines.
        var visibleBody = cleanBody.replace(/\s+/g, " ")
          .trim();
        if (rawBody.length >= 200 && visibleBody.length <= 40 &&
            visibleBody.length < rawBody.length * 0.1) {
          hb.push("[The message body was mostly invisible " +
            "padding \u2014 spacing and zero-width stuffing, " +
            "stripped above; the headers are the substance " +
            "of this message.]");
        }
      }
      return hb.join("\n");
    }
    if (key === "linkComment") {
      // v1.0.73 (queued-guided-form-fields.md): the Comments
      // box on the LINK-host report — the hosting frame
      // stated plainly: the site is HOSTED by the provider
      // being written to and was ADVERTISED in the spam; the
      // sender is a separate matter with its own lane.
      // Facts from the traced link host; no headers here —
      // they have their own field (headersBody, above).
      var lhx = a.linkHost || {};
      var lc = [];
      lc.push("I am reporting a website hosted by " +
        (lhx.host || lhx.org || "this provider") +
        " that was advertised in an unsolicited bulk email " +
        "(spam) I received. The site is the destination the " +
        "spam directs its recipients to; I am asking you to " +
        "review the hosting of that site. The message's " +
        "sender is reported separately, through the " +
        "sender-IP report on the same form.");
      lc.push("");
      if (lhx.url) lc.push("Advertised page: " + lhx.url);
      if (lhx.domain) lc.push("Advertised domain: " + lhx.domain);
      if (lhx.ip) lc.push("Website IP: " + lhx.ip);
      lc.push("Spam received: " + utcStamp(effectiveDate(a)));
      lc.push("From: " + (a.from || "unknown"));
      lc.push("Subject: " + (a.subject || "unknown"));
      if (a.ip) lc.push("Originating IP: " + a.ip);
      lc.push("");
      lc.push("The complete email header and body are in " +
        "the field above this one on the form.");
      var lcout = lc.join("\n");
      return lcout.length > 10000 ? lcout.slice(0, 10000) : lcout;
    }
    return null;
  }

  // The compose-by-link transport (?view=cm) rejects very long URLs with a
  // bare "Error 400" — no explanation, dead end (v1.0.57 field
  // failure). Keep every compose URL under a conservative budget by
  // shrinking the complaint in steps (body excerpt first, headers
  // last — the links section is never cut), and if even the smallest
  // useful complaint won't fit, fall back to paste mode: the caller
  // copies the FULL complaint to the clipboard and opens a compose
  // carrying only To/Subject plus a short "press Ctrl+V" note. The
  // panel's complaint text (and its Copy button) always carries the
  // unshrunk complaint.
  //
  // v1.0.59: the budget itself was wrong, not just optimistic.
  // v1.0.58 budgeted 10,000 chars and STILL field-failed with a
  // 400 (Oct 20, 2026, iCloud phish from 82.152.197.57): the
  // ladder landed that complaint at an 8,997-char URL — inside
  // the budget, dead anyway. Probed against thunderbird the
  // same day with content-free URLs: an absolute URL of 8,200
  // chars is accepted (302 to login), 8,201 chars gets the 400 —
  // a hard length cliff at the transport's edge, nothing to do with the
  // complaint's content (the real 8,997-char URL and a synthetic
  // one of the same length both 400; an 8,200-char one doesn't).
  // Budget is now 8,000: under the measured cliff, with a small
  // margin for URL-shape variance (account index, delegated
  // paths) the probe didn't exercise.
  var COMPOSE_URL_BUDGET = 8000;

  // v1.0.72: the paste stub's instructions are REPLACE, not
  // append (queued-registrar-paste-mode.md item 3, Michael's
  // call Nov 8 2026). Field failure: the old note said only
  // "press Ctrl+V", so the pasted complaint landed AFTER the
  // stub text — running onto its last line ("…then click
  // Send.Hello Registrar Abuse Team,") — and the stub itself
  // rode into the sent email as a preamble. The stub now
  // tells the user to select it (Ctrl+A) before pasting, so
  // the full complaint replaces it whole: no stub text in
  // the sent mail, no run-on line. The clipboard payload
  // (the complaint itself) is unchanged.
  var PASTE_NOTE = "The complaint was too long for a direct email link, " +
    "so Spam Avenger copied it to your clipboard instead.\n\n" +
    "Click in this box, press Ctrl+A (Cmd+A on a Mac) to select " +
    "this note, then press Ctrl+V (Cmd+V on a Mac) to paste the " +
    "full complaint in its place, then click Send.";

  // v1.0.95 (Gmail interface port, §19): PASTE_MODE_WARNING
  // is DELETED. Its too-long justification sentence is
  // banned — the paste-mode prediction it powered is
  // still used, but only to pick the button's label and
  // one short instruction line of steps; the steps are
  // the whole message now (panel.js carries them).
  // PASTE_NOTE above stays: it is the stub body inside
  // the compose itself, a different surface.

  // The compose URL is a transport, not a destination: panel.js
  // overrides window.open and routes these URLs to Thunderbird's
  // compose window (browser.compose.beginNew) — they never open
  // in a browser or reach any webmail service. The ?view=cm shape is the
  // parameter layout the intercept parses (to/su/body).
  function composeUrl(acct, c, bodyOverride) {
    return "" +
      "/?view=cm&fs=1" +
      "&to=" + encodeURIComponent(c.to) +
      "&su=" + encodeURIComponent(c.subject) +
      "&body=" + encodeURIComponent(
        bodyOverride != null ? bodyOverride : c.body);
  }

  function fitForCompose(acct, a) {
    var full = a.complaint || buildComplaint(a);
    if (!full) return null;
    var url = composeUrl(acct, full);
    if (url.length <= COMPOSE_URL_BUDGET) {
      return { mode: "direct", complaint: full, url: url };
    }
    var ladder = [
      { bodyCap: 2000 }, { bodyCap: 800 }, { bodyCap: 0 },
      { bodyCap: 0, headerCap: 3000 }, { bodyCap: 0, headerCap: 1500 }
    ];
    for (var i = 0; i < ladder.length; i++) {
      var c2 = buildComplaint(a, ladder[i]);
      if (!c2) continue;
      var u2 = composeUrl(acct, c2);
      if (u2.length <= COMPOSE_URL_BUDGET) {
        return { mode: "shrunk", complaint: c2, url: u2 };
      }
    }
    return { mode: "paste", complaint: full,
             url: composeUrl(acct, full, PASTE_NOTE) };
  }

  // Decode RFC 2047 encoded-words: =?charset?Q?...?= / =?charset?B?...?=
  function decodeMimeWords(s) {
    return String(s || "").replace(/=\?([^?\s]+)\?([qQbB])\?([^?]*)\?=/g,
      function (m, charset, enc, text) {
        try {
          var bytes;
          if (enc.toUpperCase() === "B") {
            var bin = atob(text);
            bytes = new Uint8Array(bin.length);
            for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
          } else {
            var qp = text.replace(/_/g, " ");
            var arr = [];
            for (var j = 0; j < qp.length; j++) {
              if (qp[j] === "=" && j + 2 < qp.length &&
                  /^[0-9a-fA-F]{2}$/.test(qp.substr(j + 1, 2))) {
                arr.push(parseInt(qp.substr(j + 1, 2), 16));
                j += 2;
              } else {
                arr.push(qp.charCodeAt(j) & 0xff);
              }
            }
            bytes = new Uint8Array(arr);
          }
          return new TextDecoder(charset || "utf-8").decode(bytes);
        } catch (e) {
          return m;
        }
      });
  }

  // Decode quoted-printable body text (soft breaks + =XX escapes).
  function decodeQP(text) {
    return String(text || "")
      .replace(/=\r?\n/g, "")
      .replace(/=([0-9A-Fa-f]{2})/g, function (m, hex) {
        return String.fromCharCode(parseInt(hex, 16));
      });
  }

  function decodeBody(bodyText, headers) {
    var cte = getFirst(headers, "content-transfer-encoding").toLowerCase();
    var t = String(bodyText || "");
    try {
      if (cte.indexOf("base64") !== -1 && t.length > 100) {
        var bin = atob(t.replace(/\s+/g, ""));
        var bytes = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        return new TextDecoder("utf-8").decode(bytes);
      }
    } catch (e) {}
    // v1.0.33: decode quoted-printable ONLY when this entity/part
    // actually declares it, or the text shows QP soft line breaks
    // ("=" at end of line). The old bare /=[0-9A-Fa-f]{2}/ sniff
    // false-fired on innocent plain text containing "=32" etc.
    // (e.g. "pid=32344&vid=222…"): decodeQP then converted "=32" to
    // "2" and "=22" to a `"` byte, which truncated URLs at the
    // extractUrls regex — real links came out mangled.
    if (cte.indexOf("quoted-printable") !== -1 || /=\r?\n/.test(t)) {
      try { return decodeQP(t); } catch (e) {}
    }
    return t;
  }

  // --- MIME part walking (v1.0.32) ---
  // Typical spam is multipart/*: the TOP-LEVEL headers rarely declare
  // a Content-Transfer-Encoding — each MIME part carries its own.
  // decodeBody() alone only honors the top level, so a base64 HTML
  // part was never decoded and extractUrls() scanned base64 gibberish
  // (the confirmed root cause of empty link lists on multipart spam).

  // Boundary parameter out of the Content-Type header, or null.
  function mimeBoundary(headers) {
    var ct = getFirst(headers, "content-type");
    var m = ct.match(/boundary\s*=\s*(?:"([^"]+)"|([^;\s]+))/i);
    if (!m) return null;
    return m[1] || m[2] || null;
  }

  // Split a multipart entity's body into [{headers, body}, ...].
  // Returns [] when the entity isn't multipart or has no boundary.
  function mimeParts(bodyText, headers) {
    var ct = getFirst(headers, "content-type").toLowerCase();
    if (ct.indexOf("multipart/") !== 0) return [];
    var boundary = mimeBoundary(headers);
    if (!boundary) return [];
    var segments = String(bodyText).split("--" + boundary);
    var parts = [];
    for (var i = 1; i < segments.length; i++) { // [0] is the preamble
      var seg = segments[i];
      if (/^--/.test(seg)) break; // closing delimiter; rest is epilogue
      seg = seg.replace(/^[ \t]*\r?\n/, "").replace(/\r?\n[ \t]*$/, "");
      if (!seg.trim()) continue;
      parts.push({
        headers: parseHeaders(seg),
        body: seg.split(/\r?\n\r?\n/).slice(1).join("\n\n")
      });
    }
    return parts;
  }

  // Decode every MIME part per its OWN Content-Transfer-Encoding.
  // One level of nesting is walked (e.g. multipart/alternative
  // inside multipart/mixed). Returns an array of decoded part bodies.
  function decodeMimeParts(bodyText, headers) {
    var out = [];
    mimeParts(bodyText, headers).forEach(function (p) {
      out.push(decodeBody(p.body, p.headers));
      mimeParts(p.body, p.headers).forEach(function (sub) {
        out.push(decodeBody(sub.body, sub.headers));
      });
    });
    return out;
  }

  // The Received header the traced IP actually came from (best evidence).
  function evidenceHeader(headers, ip) {
    var recvd = getAll(headers, "received");
    if (!ip || !recvd.length) {
      return recvd.length ? recvd[recvd.length - 1].slice(0, 300) : null;
    }
    for (var i = recvd.length - 1; i >= 0; i--) {
      if (recvd[i].indexOf(ip) !== -1) return recvd[i].slice(0, 300);
    }
    return recvd[recvd.length - 1].slice(0, 300);
  }

  function analyze(rawText) {
    var headers = parseHeaders(rawText);
    var rawBody = String(rawText).split(/\r?\n\r?\n/).slice(1).join("\n\n");
    var bodyText = decodeBody(rawBody, headers);
    var text = stripTags(bodyText).slice(0, 100000);
    var from = decodeMimeWords(getFirst(headers, "from"));
    var replyTo = decodeMimeWords(getFirst(headers, "reply-to"));
    var subject = decodeMimeWords(getFirst(headers, "subject"));
    var date = getFirst(headers, "date");
    var messageId = getFirst(headers, "message-id");
    // v1.0.32: also decode each MIME part on its own terms (a base64
    // or quoted-printable part inside a multipart message) and scan
    // the decoded part bodies — raw and tag-stripped — for links.
    var urlText = bodyText + " " + text;
    var partBodies = decodeMimeParts(rawBody, headers);
    var partTexts = [];
    partBodies.forEach(function (partBody) {
      var partText = stripTags(partBody);
      partTexts.push(partText);
      urlText += " " + partBody + " " + partText;
    });
    var urls = leadWithPages(extractUrls(urlText));
    // v1.0.98: classify the extracted URLs by the tag
    // context they were found in — the raw sources are the
    // decoded bodies (markup intact), the text sources
    // their tag-stripped forms. Furniture-only URLs (image
    // and media sources, stylesheet and DTD/namespace
    // references) stay in `urls` as evidence; the payload
    // trace and primaryLink read the verdict from here.
    var furnitureUrls = furnitureOnlyUrls(urls,
      [bodyText].concat(partBodies),
      [text].concat(partTexts));
    var ip = originIp(headers);
    var rf = redFlags(from, urls, text);
    // v1.0.67: Microsoft tenant-account signals, from the
    // headers alone (investigate re-checks with the PTR host).
    var authResults = parseAuthResults(headers);
    var recvHosts = receivedHosts(headers);
    // v1.0.72 (.73): retain the Received stamps (header
    // order) and resolve the effective message date once,
    // here — see resolveEffectiveDate. The raw Date header
    // stays on .date for anything that quotes it.
    var recvStamps = getAll(headers, "received").map(receivedStampOf);
    var sendingServer = sendingServerFor(headers, ip);
    var a0 = {
      from: from, replyTo: replyTo,
      subject: subject, date: date, messageId: messageId,
      recipient: recipientOf(headers),
      ip: ip, urls: urls, furnitureUrls: furnitureUrls,
      urlHosts: rf.urlHosts, senderDomain: rf.senderDomain,
      flags: rf.flags,
      sextortion: detectSextortion(text),
      ingressReceived: evidenceHeader(headers, ip),
      fullHeaders: String(rawText).split(/\r?\n\r?\n/)[0] || "",
      bodyText: text,
      bodyPreview: text.slice(0, 1500),
      authResults: authResults,
      authAllPass: authAllPass(authResults),
      dkimAligned: dkimAlignedPass(headers, rf.senderDomain),
      receivedHosts: recvHosts,
      receivedStamps: recvStamps,
      effectiveDate: resolveEffectiveDate(date, recvStamps, true),
      sendingServer: sendingServer,
      msProtectionHost: recvHosts.some(isMicrosoftProtectionHost) ||
        isMicrosoftProtectionHost(sendingServer)
    };
    a0.msAccountReport = isMsAccountCase(a0);
    // v1.0.97: the panel's masking preference, stamped
    // here so every builder downstream reads the same
    // verdict off the analysis (evidenceHeaders).
    a0.maskRecipient = maskRecipientPref !== false;
    // v1.0.97 (the Gmail build's RC04): the Reply-To
    // spoof tell — a Reply-To at a big free-mail brand,
    // unrelated to the From domain, is the message's
    // decoy (see replyToSpoofOf). Computed once, here;
    // rides the analysis into Red flags and the
    // complaint narratives.
    a0.replyToSpoof = replyToSpoofOf(a0);
    if (a0.replyToSpoof) {
      a0.flags = (a0.flags || []).concat(
        [replyToSpoofFlag(a0.replyToSpoof)]);
    }
    return a0;
  }

  // Full pipeline: analyze -> RDAP -> PTR -> complaint.
  function investigate(rawText, onProgress) {
    var a = analyze(rawText);
    function prog(s) { if (onProgress) { try { onProgress(s); } catch (e) {} } }
    if (!a.ip) {
      a.stage = "no-ip";
      return Promise.resolve(a);
    }
    prog("Looking up " + a.ip + "…");
    return rdapLookup(a.ip).then(function (rdap) {
      a.org = rdap ? extractOrg(rdap) : null;
      a.abuse = rdap ? extractAbuse(rdap) : null;
      a.hyperscaler = rdap ? hyperscalerOf(rdap) : null;
      prog("Reverse DNS…");
      return reverseDns(a.ip);
    }).then(function (host) {
      a.host = host;
      // v1.0.67: re-check the Microsoft tenant-account case with
      // the PTR host in hand (the headers alone usually settle
      // it — the protection hostname rides the ingress Received
      // hop — but a PTR naming the pool counts too). When it
      // fires, the Report Abuse lane is NOT skipped: it switches
      // to the account report built by buildComplaint below.
      a.msAccountReport = isMsAccountCase(a);
      a.skipComplaint = a.msAccountReport
        ? false : whitelisted(host);
      a.providerAdvice = (!a.msAccountReport && a.skipComplaint)
        ? providerAdvice(host) : null;
      // A sender on Google's own mail hosts gets the report-to-Google lane;
      // other providers can't.
      a.reportToGoogle = !!(a.skipComplaint &&
        /google\.com|googlemail\.com/i.test(String(host || "")));
      // v1.0.68: in the Microsoft tenant-account case only,
      // check the "no website" tell for the sender domain
      // (A/AAAA for the apex and the www host, via dns.google).
      // The flag is set ONLY on a confirmed-empty result; any
      // error or uncertainty leaves it unset and nothing is
      // asserted anywhere. The four queries run in parallel
      // on a short timeout and any failure falls through to
      // the normal finish — the panel never blocks on this.
      var finish = function () {
        var c = buildComplaint(a);
        a.complaint = c;
        a.stage = "done";
        return a;
      };
      if (a.msAccountReport) {
        var dom = (senderEmail(a.from).match(/@([\w.-]+)/) || [])[1] ||
          a.senderDomain || "";
        return domainNoWebsite(dom).then(function (none) {
          a.senderDomainNoWebsite = none === true;
          return finish();
        }).catch(function () { return finish(); });
      }
      return finish();
    });
  }

  // --- v1.0.72: lane gating — live-website checks, real-host
  // discovery, repeat-offender memory, three-way classification
  // (queued Nov 6 2026 from two field cases the same day: the
  // Stoltz Syndicate working-capital pitch, whose sender domain
  // had NO website while the panel drafted a hosting complaint
  // against a front-door address, and a Capital One phish whose
  // sending IP Michael had already reported four days earlier).
  // Michael's rule, his words: a domain with no website is a
  // flag in itself, and the panel should only recommend useful
  // lanes. Every lane shown must be a lane that can do
  // something. The pure decision logic lives here (Node-tested);
  // the network work (site probes, DoH, crt.sh) runs through
  // the background worker and content.js orchestration.
  //
  // Panel copy is plain sentences that say what a thing means
  // AND what follows from it — never cryptic tech shorthand.
  // The two explanation lines below are Michael's wording.

  // Shown when the sender domain has no live website: the
  // website-host lane is suppressed entirely (no button, no
  // drafted complaint) and this sentence stands in its place.
  var NO_SITE_EXPLANATION = "The domain is only used to send " +
    "spam and has no live website, so reporting abuse to a " +
    "hosting company is not viable/useful.";

  // Shown when a website exists but the company actually
  // hosting it cannot be identified from outside (the site
  // sits behind a front-door proxy whose origin never leaks).
  // Names nobody — the front-door company is never mentioned
  // to the user, at all.
  var HOST_HIDDEN_EXPLANATION = "The company hosting this " +
    "website is hidden, so a hosting complaint can't be " +
    "delivered.";

  // Registrar parking / placeholder signatures. Conservative
  // on purpose: a marker must be parking-specific (a parking
  // service's own name, or the sale/parked phrasing itself) —
  // a thin but REAL small-business page carries none of these,
  // and "for sale" alone (a shop selling things) never trips:
  // every sale marker below is about the DOMAIN being sold.
  var PARKED_MARKERS = [
    "sedoparking", "parkingcrew", "parklogic", "bodis parking",
    "bodis.com", "parked domain", "domain is parked",
    "this domain is parked", "web page is parked",
    "domain is for sale", "this domain is for sale",
    "buy this domain", "domain name is for sale",
    "the domain name is for sale", "purchase this domain",
    "this domain name is for sale", "domain has been registered",
    "has been parked", "parked free of charge",
    "future home of", "website coming soon",
    "this page is parked", "parking page"
  ];

  // True when fetched page text is a registrar parking page or
  // a placeholder. The empty-shell case (a response whose
  // visible text is nearly empty) counts ONLY when the raw
  // page is also small and scriptless — a script-driven page
  // (a real site, or a lure kit) always carries scripts and
  // bulk, and must never read as "no website". The visible
  // length is measured on the probe's extracted TEXT, never
  // re-derived from the raw HTML: a small real page says who
  // it is in its text even when its markup is tiny.
  function isParkedPage(text, rawHtml) {
    var t = String(text || "").toLowerCase();
    for (var i = 0; i < PARKED_MARKERS.length; i++) {
      if (t.indexOf(PARKED_MARKERS[i]) !== -1) return true;
    }
    var raw = String(rawHtml || "");
    if (t.trim().length < 20 && raw.length < 2000 &&
        raw.toLowerCase().indexOf("<script") === -1) return true;
    return false;
  }

  // The live-website verdict for one domain, from the two
  // facts the panel gathers: the confirmed-empty DNS result
  // (domainNoWebsite's semantics: true ONLY when every A/AAAA
  // query for the apex and www answered empty) and the site
  // probe the background worker ran ({outcome:"response",
  // status, text, raw} or {outcome:"error"} or null).
  //   "live"   — a server answered with real content (any HTTP
  //              status: a real host answering 4xx/5xx is still
  //              a host with an abuse desk)
  //   "parked" — a parking/placeholder page answered
  //   "nosite" — confirmed-empty DNS, or a front-door address
  //              answering with its origin-error codes
  //              (520–523: the proxy itself says no working
  //              origin stands behind it)
  //   "unknown"— anything else. A probe that fails at network
  //              level while DNS records exist proves nothing
  //              (bot walls, TLS faults, geo-blocks), and the
  //              panel asserts NOTHING on unknown — the lanes
  //              render exactly as they did before v1.0.72.
  function classifySiteProbe(input) {
    var p = (input && input.probe) || null;
    if (p && p.outcome === "response") {
      // Parking/placeholder pages serve success statuses; an
      // error response from a real server is a live host
      // refusing, never a parking page — so the parked test
      // runs on 2xx answers only.
      if (p.status >= 200 && p.status < 300 &&
          isParkedPage(p.text, p.raw)) return "parked";
      if (input.frontDoor && p.status >= 520 && p.status <= 523) {
        return "nosite";
      }
      return "live";
    }
    if (input && input.dnsEmpty === true) return "nosite";
    return "unknown";
  }

  // Front-door proxy networks: the site's public address
  // belongs to a company that only passes traffic through to
  // the real host behind it (Cloudflare's published ranges,
  // the case that started this feature — the Stoltz domain's
  // website IP 104.21.31.65). Detection exists ONLY so the
  // panel can hunt the real host; the front-door company is
  // never named in panel copy.
  var FRONT_DOOR_V4 = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
    "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "172.64.0.0/13", "131.0.72.0/22",
    // v1.0.93: 104.24.0.0/14 is Cloudflare's too (it was
    // in CLOUDFLARE_V4 below from the start but missing
    // here) — a host whose only A record sits in it never
    // entered the front-door branch at all, so the origin
    // hunt and the Cloudflare question never ran for it.
    "104.24.0.0/14"
  ];
  var FRONT_DOOR_V6 = [
    "2606:4700:", "2803:f800:", "2405:b500:", "2405:8100:",
    "2a06:98c0:"
  ];

  function ipv4ToInt(ip) {
    var parts = String(ip || "").split(".");
    if (parts.length !== 4) return null;
    var n = 0;
    for (var i = 0; i < 4; i++) {
      var v = parseInt(parts[i], 10);
      if (isNaN(v) || v < 0 || v > 255) return null;
      n = n * 256 + v;
    }
    return n;
  }

  function ipv4InCidr(ip, cidr) {
    var bits = String(cidr || "").split("/");
    var base = ipv4ToInt(bits[0]);
    var addr = ipv4ToInt(ip);
    var len = parseInt(bits[1], 10);
    if (base === null || addr === null || isNaN(len)) return false;
    if (len === 0) return true;
    var div = Math.pow(2, 32 - len);
    return Math.floor(addr / div) === Math.floor(base / div);
  }

  function isFrontDoorIp(ip) {
    var s = String(ip || "").trim().toLowerCase();
    if (!s) return false;
    if (s.indexOf(":") !== -1) {
      return FRONT_DOOR_V6.some(function (p) {
        return s.indexOf(p) === 0;
      });
    }
    return FRONT_DOOR_V4.some(function (c) {
      return ipv4InCidr(s, c);
    });
  }

  // v1.0.92: Cloudflare's complete published IPv4 ranges.
  // The front-door set above is Cloudflare's too, but this
  // list adds 104.24.0.0/14 and answers a different
  // question: not "is a proxy hiding the host" but "is the
  // proxy CLOUDFLARE" — because Cloudflare runs a public
  // abuse form that forwards the report to the real host
  // and hands the host the origin address (and, on a
  // confirmed phishing page, puts a warning page in front
  // of it). Michael's call (Nov 25 2026): when the link's
  // host hides behind Cloudflare and the origin cannot be
  // found, the panel names Cloudflare and offers that
  // form — the one exception to the front-door company
  // never being named in panel copy.
  var CLOUDFLARE_V4 = [
    "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13",
    "162.158.0.0/15", "108.162.192.0/18", "141.101.64.0/18",
    "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "173.245.48.0/20", "131.0.72.0/22"
  ];

  function isCloudflareIp(ip) {
    var s = String(ip || "").trim();
    if (!s || s.indexOf(":") !== -1) return false;
    return CLOUDFLARE_V4.some(function (c) {
      return ipv4InCidr(s, c);
    });
  }

  // The pure verdict over two DoH Answer lists: the host's
  // A records and the registrable domain's NS records
  // (either may be null when its query failed). Returns
  // null when the A side is unknown — callers assert
  // nothing then. Otherwise {fronted, via, ips}: fronted
  // when ANY A record sits in Cloudflare's ranges; via is
  // "ns" when the domain's NS records also end in
  // ns.cloudflare.com (the two signals agree — the
  // v2.hocnfl.com shape: A 172.67.159.214 / 104.21.82.170,
  // NS ligia / henrik.ns.cloudflare.com), else "ip". An
  // NS match alone never flags: a domain can delegate DNS
  // to Cloudflare without proxying its web traffic.
  function cloudflareVerdictFromAnswers(aAns, nsAns) {
    if (!Array.isArray(aAns)) return null;
    var ips = [];
    aAns.forEach(function (r) {
      if (r && r.type === 1 && r.data) {
        ips.push(String(r.data).trim());
      }
    });
    var fronted = ips.some(isCloudflareIp);
    var nsCf = Array.isArray(nsAns) && nsAns.some(function (r) {
      return r && r.type === 2 &&
        /ns\.cloudflare\.com\.?$/i.test(String(r.data || "").trim());
    });
    return {
      fronted: fronted,
      via: (fronted && nsCf) ? "ns" : "ip",
      ips: ips
    };
  }

  // The network half: resolve the host's A records and
  // the registrable domain's NS records over the same
  // dns.google plumbing as everything else here, then
  // run the pure verdict. Best-effort and silent: any
  // failure resolves null and callers simply never offer
  // the lane. Cached per host — but ONLY a real verdict
  // is cached (v1.0.93): the RC03 build cached a null
  // (failed) result for the rest of the page session, so
  // one slow DNS answer at the end of the long gating
  // chain took the lane down for every later open of the
  // message in that tab, with no way to recover. A null
  // now evicts itself, and the A query gets one retry —
  // dnsAnswerList's budget is 3 seconds and this check
  // runs after dozens of earlier round trips.
  var cloudflareCache = {};
  function cloudflareFrontedFor(host) {
    var h = String(host || "").toLowerCase().replace(/\.$/, "");
    if (!h || h.indexOf(".") === -1) return Promise.resolve(null);
    if (cloudflareCache[h]) return cloudflareCache[h];
    var rg = registrableDomain(h) || h;
    function aAnswers() {
      return dnsAnswerList(h, "A").then(function (ans) {
        if (ans !== null) return ans;
        return dnsAnswerList(h, "A"); // one retry on failure
      });
    }
    var p = Promise.all([aAnswers(),
        dnsAnswerList(rg, "NS")])
      .then(function (rs) {
        return cloudflareVerdictFromAnswers(rs[0], rs[1]);
      })
      .catch(function () { return null; })
      .then(function (v) {
        if (v === null && cloudflareCache[h] === p) {
          delete cloudflareCache[h]; // failures are not sticky
        }
        return v;
      });
    cloudflareCache[h] = p;
    return p;
  }

  // The gating's Cloudflare decision, pure: given the
  // link-host info the panel ALREADY resolved (info.ip is
  // one of the host's A answers — websiteHostFor fetched
  // it moments earlier) and the cloudflareFrontedFor
  // verdict (possibly null when its lookups failed),
  // return the lane's "via" — "ns" / "ip" — or null when
  // nothing says Cloudflare. The in-hand address is
  // enough on its own (v1.0.93): RC03 asked DNS a second
  // time at the very end of the gating chain and let a
  // silent null there veto a lane the resolved address
  // had already proven. The fresh verdict can still
  // speak first (it sees every A record, and the NS
  // signal), but its failure no longer vetoes the fact
  // in hand.
  function cloudflareViaFor(info, verdict) {
    if (verdict && verdict.fronted) return verdict.via || "ip";
    if (info && info.ip && isCloudflareIp(info.ip)) return "ip";
    return null;
  }

  // Origin discovery's payoff: the first candidate address
  // that is a real, public, non-front-door host. Candidates
  // come from the leaks a front-door setup leaves (grey-cloud
  // subdomains, MX targets, SPF ip4 mechanisms, crt.sh names);
  // null when every candidate is the front door itself or
  // unusable — the origin is then genuinely hidden from
  // outside, and the lane turns off instead of guessing.
  function pickOriginIp(ips) {
    if (!Array.isArray(ips)) return null;
    for (var i = 0; i < ips.length; i++) {
      var ip = String(ips[i] || "").trim();
      if (!ip) continue;
      if (ip.indexOf(":") === -1 && isPrivateIp(ip)) continue;
      if (isFrontDoorIp(ip)) continue;
      return ip;
    }
    return null;
  }

  // websiteHostFor's sibling for an address origin discovery
  // already found: same info shape, same RDAP/PTR identity —
  // the website complaint then aims at the REAL host's desk.
  function websiteHostForIp(domain, ip) {
    var dom = String(domain || "").toLowerCase().replace(/\.$/, "");
    if (!ip) return Promise.resolve(null);
    return Promise.all([rdapLookup(ip), reverseDns(ip)])
      .then(function (rs) {
        var rdap = rs[0];
        var info = {
          domain: dom,
          ip: ip,
          host: rs[1] || "unknown",
          org: rdap ? extractOrg(rdap) : null,
          abuse: rdap ? extractAbuse(rdap) : null,
          hyperscaler: rdap ? hyperscalerOf(rdap) : null,
          checkedDate: new Date().toISOString().slice(0, 10)
        };
        info.formLane = websiteFormLane(info);
        return info;
      }).catch(function () { return null; });
  }

  // The one-statement authentication summary for the details
  // block. Michael's exact words for the all-missing case:
  // "Missing standard SPF, DKIM, and DMARC authentication" —
  // the term list adapts to whichever mechanisms are actually
  // missing. "Missing" means the mechanism produced no result
  // at all (SPF "none" — no record published; no DKIM
  // signature; no DMARC result): a mechanism that FAILED is
  // present-but-broken, a different fact the flags and the
  // complaint already carry, and it is NOT listed here.
  // Null when nothing is missing (no summary line).
  function authSummaryLine(auth) {
    if (!auth) return null;
    var names = [["spf", "SPF"], ["dkim", "DKIM"], ["dmarc", "DMARC"]];
    var missing = [];
    names.forEach(function (pair) {
      var v = auth[pair[0]];
      if (v === "none" || v === null || typeof v === "undefined") {
        missing.push(pair[1]);
      }
    });
    if (!missing.length) return null;
    var list;
    if (missing.length === 1) list = missing[0];
    else if (missing.length === 2) list = missing.join(" and ");
    else list = missing.slice(0, -1).join(", ") + ", and " + missing[2];
    return "Missing standard " + list + " authentication";
  }

  // The message's primary link: a.urls already leads with page
  // candidates (leadWithPages in analyze), so the first entry
  // is the payload/CTA link whenever the message carries one.
  // v1.0.98: furniture-only URLs are skipped — a message
  // whose only links are a borrowed logo and a DTD has no
  // primary link at all, and no lane may name one as its
  // page.
  function primaryLink(a) {
    if (!a || !a.urls || !a.urls.length) return null;
    for (var i = 0; i < a.urls.length; i++) {
      if (!isFurnitureUrl(a, a.urls[i])) return a.urls[i];
    }
    return null;
  }

  function hostOfUrl(u) {
    var m = String(u || "").match(/^https?:\/\/([^/?#]+)/i);
    if (!m) return "";
    return m[1].split("@").pop().split(":")[0].toLowerCase()
      .replace(/^www\./, "");
  }

  function primaryLinkDomain(a) {
    var u = primaryLink(a);
    if (!u) return null;
    var host = hostOfUrl(u);
    if (!host || host.indexOf(".") === -1) return null;
    return registrableDomain(host);
  }

  // The LINK host complaint: the website complaint's sibling,
  // aimed at whoever hosts the page the message's link leads
  // to — phish payloads virtually never live on the From
  // domain; they live where the button points. Same {to,
  // subject, body} shape, same evidence tail. Null when there
  // is no link trace, no published abuse contact, or the host
  // is a form-only lane (the panel shows that lane's form kit
  // instead, via buildLinkFormEvidence).
  function buildLinkComplaint(a, opts) {
    if (!a || !a.linkHost) return null;
    return buildLinkComplaintFor(a, a.linkHost, opts);
  }

  // v1.0.95: the scoped sibling — the same letter against
  // an explicit host record (a payload domain's traced
  // host, below), with an optional redirect chain
  // (opts.viaRedirect: { parentDomain, chain }) stated as
  // evidence. With no viaRedirect and the analysis's own
  // linkHost, the output is buildLinkComplaint's exactly,
  // prior-report section included; scoped callers pass
  // opts.prior === false (the prior reports on file
  // concern the sender's desks, not this one).
  function buildLinkComplaintFor(a, w, opts) {
    opts = opts || {};
    if (!a || !w) return null;
    // Dressing stand-down (builder level): the link
    // lands on a platform's own service (WhatsApp
    // click-to-chat, a Facebook page) — its host is
    // not hosting a fraud page, and no host complaint
    // names it.
    if (dressingHitForHostRecord(w)) return null;
    if (!w.ip || !w.abuse || w.formLane) return null;
    var domain = w.domain || primaryLinkDomain(a) || "unknown";
    var L = [];
    L.push("Hello Abuse Team,");
    L.push("");
    pushDoNotForward(L);
    L.push("");
    L.push("You host a web page that a fraud message is using " +
      "as its landing page. The message detailed below sends " +
      "its readers to this page on your network:");
    L.push("");
    L.push("  Page:           " + (w.url || "unknown"));
    L.push("  Domain:         " + domain);
    L.push("  Website IP:     " + w.ip +
      (w.org ? " (" + w.org + ")" : "") +
      (w.checkedDate ? " — resolving there when checked on " +
        w.checkedDate : ""));
    L.push("  Claimed sender: " + (a.from || "unknown"));
    L.push("  Subject:        " + (a.subject || "unknown"));
    L.push("  Date received:  " + (effectiveDate(a) || "unknown"));
    complaintLinks(L, a);
    if (opts.viaRedirect) {
      var vrL = opts.viaRedirect;
      L.push("");
      L.push("  The message's own link points at " +
        (vrL.parentDomain || "another domain") +
        "; following it lands on this page. Redirect chain" +
        (vrL.checkedDate ? " (observed " + vrL.checkedDate + ")"
          : "") + " (defanged):");
      (vrL.chain || []).forEach(function (u) {
        L.push("    - " + defangUrl(u));
      });
    }
    L.push("");
    var prsL = opts.prior === false
      ? null : priorReportSection(a.priorReports);
    if (prsL) { L.push(prsL); L.push(""); }
    complaintEvidenceTail(L, a, opts);
    L.push("The page is the piece of the operation its readers " +
      "are sent to. Please investigate and suspend hosting " +
      "for it. Thank you.");
    L.push("");
    L.push("@SeraphSheriff");
    return {
      to: w.abuse,
      subject: "Hosting abuse complaint — fraud page at " +
        domain + " on " + w.ip,
      body: L.join("\n")
    };
  }

  // The link lane's form-kit evidence block: buildHostingForm-
  // Evidence's sibling for a form-only link host — the mail
  // kit's slices claim the message was SENT from the report's
  // IP, false for a link address, so this block says what is
  // true: the message's LINK leads to a page hosted there.
  function buildLinkFormEvidence(a, opts) {
    if (!a || !a.linkHost || !a.linkHost.ip) return null;
    return buildLinkFormEvidenceFor(a, a.linkHost, opts);
  }

  // v1.0.95: the scoped sibling — the same block against an
  // explicit host record (a payload domain's traced host),
  // with an optional redirect chain (opts.viaRedirect)
  // stated as evidence.
  function buildLinkFormEvidenceFor(a, w, opts) {
    opts = opts || {};
    var headerCap = opts.headerCap != null ? opts.headerCap : 8000;
    if (!a || !w || !w.ip) return null;
    if (dressingHitForHostRecord(w)) return null;
    var domain = w.domain || primaryLinkDomain(a) || "unknown";
    var L = [];
    L.push("A spam / fraud message I received sends its " +
      "readers to a page hosted on your network: " +
      (w.url || domain) + ". The page is hosted at IP address " +
      w.ip + (w.org ? " (registered to " + w.org + ")" : "") +
      (w.checkedDate ? ", checked on " + w.checkedDate : "") +
      ". Please investigate and suspend hosting for this " +
      "page. The message details and full headers follow as " +
      "evidence.");
    L.push("");
    L.push("Page: " + (w.url || "unknown"));
    L.push("Domain: " + domain);
    L.push("Website IP: " + w.ip);
    if (w.checkedDate) L.push("Resolving there when checked: " + w.checkedDate);
    L.push("From: " + (a.from || "unknown"));
    L.push("Subject: " + (a.subject || "unknown"));
    L.push("Date/time received (UTC): " + utcStamp(effectiveDate(a)));
    if (a.ingressReceived) L.push("Received: " + ingressLine(a));
    if (a.urls && a.urls.length) {
      L.push("Links in message (defanged — read hxxps as https and [.] as .):");
      a.urls.slice(0, 10).forEach(function (u) { L.push("  - " + defangUrl(u)); });
    }
    if (opts.viaRedirect) {
      var vrF = opts.viaRedirect;
      L.push("");
      L.push("The message's own link points at " +
        (vrF.parentDomain || "another domain") +
        "; following it lands on this page. Redirect chain" +
        (vrF.checkedDate ? " (observed " + vrF.checkedDate + ")"
          : "") + " (defanged):");
      (vrF.chain || []).forEach(function (u) {
        L.push("  - " + defangUrl(u));
      });
    }
    L.push("");
    if (a.fullHeaders) {
      var th = evidenceHeaders(a);
      var fh = th.text;
      var truncated = fh.length > headerCap;
      if (truncated) fh = fh.slice(0, headerCap);
      L.push("Full headers (plain text, as received):");
      fh.split("\n").forEach(function (ln) { L.push(ln); });
      if (th.stripped) L.push("[ARC/DKIM signature blocks omitted — routing and authentication headers are complete]");
      if (truncated) L.push("[headers truncated at " + headerCap + " characters]");
    if (th.masked) L.push("[" + MASK_DISCLOSURE_LINE + "]");
    } else if (a.ingressReceived) {
      L.push("Key headers as evidence:");
      L.push("  Message-ID: " + (a.messageId || "unknown"));
      L.push("  Received: " + ingressLine(a));
    }
    return L.join("\n");
  }

  // The HOST lane for a payload domain: the link lane's
  // own builders against the domain's traced host record
  // (the panel sets pd.hostInfo.url to the representative
  // page first — the message's own link, or the redirect
  // target the walk reached). The redirect chain rides
  // as evidence on redirect rows.
  function buildPayloadHostComplaint(a, pd) {
    if (!a || !pd || !pd.hostInfo) return null;
    if (payloadRowStoodDown(pd)) return null;
    // The furniture guard, mirrored from finishHost so a
    // rebuild from anywhere meets the same closed lane.
    if (pd.furnitureOnly) return null;
    // The bystander guard, mirrored from finishHost so a
    // rebuild from anywhere meets the same closed lane.
    if (pd.bystander &&
        (pd.urls || []).indexOf(primaryLink(a)) === -1) {
      return null;
    }
    // The link builders read the page URL off the host
    // object (the sender lane merges primaryLink(a) in
    // the same way); a payload row's URL rides along or
    // the letter would report "Page: unknown".
    var w = Object.assign({}, pd.hostInfo,
      { url: pd.url || null });
    return buildLinkComplaintFor(a, w, {
      prior: false, viaRedirect: pd.viaRedirect || null
    });
  }

  function buildPayloadHostFormEvidence(a, pd) {
    if (!a || !pd || !pd.hostInfo) return null;
    if (payloadRowStoodDown(pd)) return null;
    if (pd.furnitureOnly) return null;
    var w = Object.assign({}, pd.hostInfo,
      { url: pd.url || null });
    return buildLinkFormEvidenceFor(a, w, {
      viaRedirect: pd.viaRedirect || null
    });
  }

  // The Cloudflare evidence for a payload domain whose
  // host hides behind Cloudflare: the primary link's
  // Cloudflare lane in payload form — a summary stating
  // what Cloudflare is being asked to do (forward the
  // report to the hosting provider and the site
  // operator), this domain's facts and links, the
  // redirect chain when the walk found it there, and the
  // standard headers/body evidence tail.
  function buildPayloadCloudflareEvidence(a, pd, opts) {
    opts = opts || {};
    if (!a || !pd) return null;
    if (pd.furnitureOnly) return null;
    // Dressing / benign destination: no Cloudflare
    // forwarding report names the platform either. A
    // Cloudflare TENANT row (workers.dev & kin) keeps
    // this evidence — it is that row's platform lane.
    if (pd.benign || dressingHitForRow(pd) ||
        popularHitForRow(pd)) return null;
    var domain = pd.domain || "unknown";
    var L = [];
    L.push("A spam / fraud message I received sends its " +
      "readers to a page that sits behind Cloudflare: " +
      (pd.url || domain) + ". Cloudflare hides the " +
      "company really hosting it, so a hosting complaint " +
      "cannot be delivered to that company directly. " +
      "This report asks Cloudflare to forward it to the " +
      "hosting provider and the site operator, as its " +
      "abuse form offers, and to review the account " +
      "serving this page.");
    L.push("");
    L.push("Domain: " + domain);
    if (pd.url) L.push("Advertised page: " + pd.url);
    if (pd.viaRedirect) {
      var vrC = pd.viaRedirect;
      L.push("Reached by redirect from " +
        (vrC.parentDomain || "the message's link domain") +
        " — redirect chain:");
      (vrC.chain || []).forEach(function (u) {
        L.push("  - " + u);
      });
    }
    L.push("From: " + (a.from || "unknown"));
    L.push("Subject: " + (a.subject || "unknown"));
    L.push("Date/time received (UTC): " +
      utcStamp(effectiveDate(a)));
    if (a.ip) L.push("Sending IP: " + a.ip);
    L.push("");
    complaintEvidenceTail(L, a, opts);
    return L.join("\n");
  }

  // The Cloudflare evidence for the LINK host lane
  // (v1.0.98 guide-content audit, Dec 21 2026):
  // buildPayloadCloudflareEvidence's message-level
  // sibling. The door used to stash the sender-frame
  // "description" slice, so Cloudflare was told the
  // message "originat[ed] from your network" and was
  // "sent from" the sender's IP on another provider —
  // the same wrong-centering Michael caught live on
  // the Gmail build's OVHcloud guide (the sender IP
  // standing where the reported site's address
  // belongs). The reported thing on this lane is the
  // page behind Cloudflare — the message's primary
  // link — and the ask is the forwarding one. The
  // sender facts ride labeled as what they are.
  function buildLinkCloudflareEvidence(a, opts) {
    opts = opts || {};
    if (!a) return null;
    var url = opts.url || primaryLink(a) || null;
    var host = opts.host ||
      (a.linkCloudflare && a.linkCloudflare.host) ||
      (url ? hostOfUrl(url) : "") || "unknown";
    var domain = (a.linkCloudflare &&
        a.linkCloudflare.domain) ||
      registrableDomain(host) || host;
    if (dressingHitForHostRecord(domain) ||
        dressingHitForHostRecord(host) ||
        (url && dressingForUrls([url]))) return null;
    var L = [];
    L.push("A spam / fraud message I received sends its " +
      "readers to a page that sits behind Cloudflare: " +
      (url || host) + ". Cloudflare hides the " +
      "company really hosting it, so a hosting complaint " +
      "cannot be delivered to that company directly. " +
      "This report asks Cloudflare to forward it to the " +
      "hosting provider and the site operator, as its " +
      "abuse form offers, and to review the account " +
      "serving this page.");
    L.push("");
    L.push("Domain: " + domain);
    if (url) L.push("Advertised page: " + url);
    L.push("From: " + (a.from || "unknown"));
    L.push("Subject: " + (a.subject || "unknown"));
    L.push("Date/time received (UTC): " +
      utcStamp(effectiveDate(a)));
    if (a.ip) L.push("Sending IP: " + a.ip);
    L.push("");
    complaintEvidenceTail(L, a, opts);
    return L.join("\n");
  }

  // The Netcraft report text for a payload domain
  // (v1.0.106, RC12): Netcraft's public report form
  // (report.netcraft.com/report) takes a URL from anyone,
  // and Netcraft works what it confirms — blocking in the
  // anti-phishing feeds it licenses to browsers and
  // antivirus, and pursuing the takedown with the host
  // and registrar itself.
  //
  // v1.0.108 (RC14, Michael's live-test catch): the text
  // is the SHORT report only — the reporting sentence
  // carrying the row's full payload page URL, the ask,
  // and a compact facts block (impersonated brand where
  // known, registrar, registration date, host IP /
  // organization). The RC12 text appended the standard
  // evidence tail — full headers and message source —
  // and Netcraft's "Extract URLs" harvested BYSTANDER
  // strings out of it into its Filtered URLs list (the
  // user's own domains and addresses, Google message-ID
  // strings) under an "invalid URLs" warning. So: NO
  // headers, NO message source, NO redirect chain, NO
  // other URLs — the built text contains exactly one
  // http(s) URL, the payload URL itself, and no email
  // addresses. The guards mirror the other payload
  // builders': furniture-only rows and bystander rows
  // not carrying the lead link get NO report — the
  // panel gates on the same conditions, so the two can
  // never disagree.
  //
  // v1.0.109 (RC15, item 4): the RC14 text still leaked
  // one bystander domain — through the FACTS block. The
  // brand line printed the analysis's brand value whole,
  // and that value was the spammer's full display-name
  // lure ("Anthem Blue Cross | colorami.com - Eft
  // Settlement"), so the extractor harvested the glued-
  // on recipient domain as a second reportable address.
  // Two layers now: the brand derivation itself is
  // cleaned at the source (cleanBrandName), and every
  // fact value passes through netcraftFactValue, which
  // strips any domain-shaped token that is not the
  // payload's own domain. After building, the ONLY
  // domain-shaped token anywhere in the text is the
  // payload URL's own domain.
  function netcraftFactValue(value, payloadDomain) {
    var s = String(value == null ? "" : value);
    s = s.replace(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b/gi,
      function (tok) {
        var t = tok.toLowerCase();
        if (payloadDomain &&
            (t === payloadDomain ||
             t.slice(-(payloadDomain.length + 1)) ===
               "." + payloadDomain)) {
          return tok;
        }
        return "";
      });
    return s.replace(/\s+/g, " ")
      .replace(/\s+([,.;:])/g, "$1").trim();
  }

  // --- v1.0.95: the spoofed-domain notice lane ---------
  // (thunderbird-spoofed-domain-notice-lane-queued.md)
  // When a From domain is proven spoofed, the complaints
  // against its website host and registrar are suppressed
  // — both belong to somebody else. The lane that OPENS
  // instead is a notice to the domain's owner: their
  // published SPF/DMARC setup (checked in DNS) lets
  // forgeries through, and the fix
  // is theirs to make. Not an accusation — the owner
  // sent nothing — and not an abuse report against them.
  // Conditions, ALL required (the queued spec):
  //   1. the From domain is proven spoofed under the
  //      existing composite (a.spoofDomainSuppressed);
  //   2. the domain's PUBLISHED records (read from DNS
  //      by domainAuthRecords — v1.0.99 respin; the
  //      message's auth verdicts do not prove what a
  //      domain publishes) are missing or toothless, or
  //      the check was inconclusive (draft then claims
  //      nothing about records);
  //   3. the domain is not the user's own (the standing
  //      never-surface-own-domain rule).
  // Recipients: the registrar's abuse contact AND the
  // owner at an address that was FOUND — the RDAP
  // registrant email first (a privacy relay address
  // counts: relays forward), else a contact address
  // published on the domain's own website (the panel
  // supplies it from the site probe). NEVER a guessed
  // address — no postmaster@ arithmetic. The registrar
  // alone when no owner address exists; the panel says
  // so plainly. The website HOST is never a recipient:
  // it has no control over the domain's DNS records.
  function senderAuthMissing(a) {
    var ar = (a && a.authResults) || {};
    function missing(v) {
      return v === null || v === undefined || v === "none";
    }
    return missing(ar.spf) && missing(ar.dmarc);
  }

  // v1.0.99 respin: the lane's condition reads the
  // PUBLISHED records (a.senderAuthRecords, from DNS),
  // not the message's auth verdicts. The lane stands
  // when a checked record is missing, when DMARC is
  // published but toothless (p=none, or pct under 100
  // — mmmgroup.com ran p=quarantine at pct=0, a policy
  // applied to no mail at all), or when the check was
  // inconclusive (the draft then makes no record claim
  // at all). Both records published and enforced is
  // the one shape with nothing to notify about. With
  // no DNS verdict on the analysis at all (older
  // callers, lookups never ran), the auth-verdict gate
  // still decides whether the lane stands — but the
  // draft asserts nothing about records either way.
  function dmarcToothless(d) {
    return !!d && (d.policy === "none" || d.pct < 100);
  }
  function spoofNoticeApplies(a) {
    if (!a || !a.spoofDomainSuppressed) return false;
    if (fromOwnDomain(a)) return false;
    var rec = a.senderAuthRecords;
    if (rec && (rec.spf !== undefined ||
        rec.dmarc !== undefined)) {
      if (rec.spf === true && rec.dmarc &&
          !dmarcToothless(rec.dmarc)) return false;
      return true;
    }
    return senderAuthMissing(a);
  }

  // Pure: the notice plan, or null when the lane does
  // not apply or nobody can be reached. siteEmail is the
  // panel's find on the domain's own website (null when
  // the site published none, or no probe ran).
  function spoofNoticePlan(a, siteEmail) {
    if (!spoofNoticeApplies(a)) return null;
    var ri = a.registrarInfo || {};
    var fromDom = a.senderDomain ||
      (a.from && senderEmail(a.from).split("@").pop()) || "";
    var domain = registrableDomain(fromDom) || String(fromDom || "");
    if (!domain) return null;
    var to = [];
    if (ri.registrarAbuse) to.push(ri.registrarAbuse);
    var ownerEmail = null, ownerRoute = null;
    var regEmail = ri.registrant && ri.registrant.email;
    var rec = a.senderAuthRecords || {};
    if (regEmail) {
      ownerEmail = regEmail; ownerRoute = "registration record";
    } else if (siteEmail) {
      ownerEmail = String(siteEmail);
      ownerRoute = "the domain's website";
    } else if (rec.dmarc && rec.dmarc.rua) {
      // The DMARC record's own reporting address — a
      // published contact, not a guess (mmmgroup.com
      // names it-security@ in rua; that is the desk).
      ownerEmail = rec.dmarc.rua;
      ownerRoute = "the domain's DMARC record";
    }
    if (ownerEmail && to.indexOf(ownerEmail) === -1) {
      to.push(ownerEmail);
    }
    if (!to.length) return null;
    return {
      domain: domain,
      to: to,
      registrarAbuse: ri.registrarAbuse || null,
      registrar: ri.registrar || null,
      ownerEmail: ownerEmail,
      ownerRoute: ownerRoute
    };
  }

  // Pure: the notice itself. Short, polite, blunt about
  // the configuration — but only about configuration
  // that was CHECKED in DNS (v1.0.99 respin). Four
  // shapes: both records checked missing (the original
  // Dec 11 2026 letter); DMARC published but toothless
  // (names p and pct accurately); one record missing,
  // the other published (names only the missing one);
  // check inconclusive or never ran (no record claim
  // at all — the forgery notice stands on its own).
  // No fraud language about the owner, no deadline, no
  // legal citations.
  function buildSpoofNotice(a, plan) {
    if (!a || !plan) return null;
    // v1.0.99 respin: the analysis carries the origin
    // as a.ip (a.org for its network); a.senderIp /
    // a.senderHost were read here but set nowhere, so
    // every draft said "an unknown address". Read the
    // real fields; when no IP was determined, say
    // nothing about one instead of printing a finding-
    // shaped unknown.
    var ip = a.senderIp || a.ip || a.originIp || null;
    var net = "";
    var org = (a.senderHost && a.senderHost.org) || a.org;
    var asn = a.senderHost && a.senderHost.asn;
    var bits = [];
    if (org) bits.push(org);
    if (asn) bits.push(asn);
    if (bits.length) net = " (" + bits.join(", ") + ")";
    var L = [];
    L.push("Hello,");
    L.push("");
    L.push("A spam message forging your domain, " + plan.domain +
      ", was received here. It did not come from your mail " +
      "systems" + (ip
        ? " — it was sent from " + ip + net + ", " +
          "infrastructure that has nothing to do with your domain."
        : "."));
    L.push("");
    L.push("Message details:");
    L.push("  Claimed sender: " + (a.from || "unknown"));
    L.push("  Subject:        " + (a.subject || "unknown"));
    L.push("  Date received:  " + (effectiveDate(a) || "unknown"));
    if (ip) L.push("  Sending IP:     " + ip);
    L.push("");
    var rec = a.senderAuthRecords || {};
    var spfChecked = rec.spf === true || rec.spf === false;
    var dmarcChecked = rec.dmarc === false || !!rec.dmarc;
    if (spfChecked && dmarcChecked &&
        rec.spf === false && rec.dmarc === false) {
      L.push("Your domain publishes no SPF record and no DMARC " +
        "policy, so receiving mail servers have no way to tell a " +
        "forgery like this from your real mail, and no way to " +
        "reject it. As long as that configuration is missing, " +
        "anyone can send mail in your domain's name and have it " +
        "delivered — the missing setup is what makes this " +
        "forgery possible, and it is enabling scammers and " +
        "spammers to trade on your name.");
      L.push("");
      L.push("The fix is on your side: publish an SPF record " +
        "naming the servers allowed to send your mail, publish " +
        "a DMARC policy (monitor at p=none first, then move to " +
        "p=reject), and sign your own outgoing mail with DKIM.");
    } else if (rec.dmarc && dmarcToothless(rec.dmarc)) {
      var d = rec.dmarc;
      if (d.policy === "none") {
        L.push("Your domain publishes a DMARC policy, but it is " +
          "set to p=none — monitor only. Receiving mail servers " +
          "are told to take no action on mail that fails " +
          "authentication, so a forgery like this is delivered " +
          "untouched.");
      } else {
        L.push("Your domain publishes a DMARC policy, but it is " +
          "set to p=" + d.policy + " with pct=" + d.pct + " — " +
          "the policy applies to " + d.pct + " percent of " +
          "failing mail. The rest is delivered untouched, " +
          "which is how this forgery arrived.");
      }
      L.push("");
      L.push("The fix is on your side: " +
        (d.policy === "none"
          ? "move the policy to p=quarantine or p=reject"
          : "raise pct to 100, and move to p=reject once you " +
            "are confident your legitimate senders all pass") +
        (rec.spf === false
          ? ", and publish an SPF record naming the servers " +
            "allowed to send your mail."
          : "."));
    } else if (spfChecked && dmarcChecked &&
        (rec.spf === false || rec.dmarc === false)) {
      var missingOne = rec.spf === false
        ? "no SPF record" : "no DMARC policy";
      var presentOne = rec.spf === false
        ? "a DMARC policy" : "an SPF record";
      L.push("Your domain publishes " + presentOne + " but " +
        missingOne + ". That gap is what lets a forgery like " +
        "this be delivered in your domain's name.");
      L.push("");
      L.push("The fix is on your side: publish " +
        (rec.spf === false
          ? "an SPF record naming the servers allowed to " +
            "send your mail."
          : "a DMARC policy (monitor at p=none first, then " +
            "move to p=reject)."));
    }
    // Inconclusive / unchecked: no record claim. The
    // forgery notice above stands on its own.
    L.push("");
    L.push("The full message is attached as a text file.");
    L.push("");
    L.push("@SeraphSheriff");
    return {
      to: plan.to.slice(),
      subject: "Your domain " + plan.domain +
        " is being used to send forged email",
      body: L.join("\n")
    };
  }

  // --- v1.0.95: false registration data (WHOIS) checks --
  // (thunderbird-false-whois-lane-queued.md) RDAP
  // registration data that is published AND demonstrably
  // false earns an ICANN RDDS Inaccuracy report. Privacy
  // protection is NOT an inaccuracy: shielded or redacted
  // records never fire (parseDomainRdap already screens
  // redacted values to null, so an absent field is an
  // unjudged field, never a finding). The bar is
  // FACIALLY false — data false on its face, or proven
  // undeliverable by a check that ran. Plausible-but-
  // unverifiable data stays silent. Evidence standard
  // (GoDaddy's own published one, adopted for every
  // registrar): a bounce or a no-mail-server verdict for
  // email, a disconnection pattern for phone, an
  // unresolvable address for postal. Non-response by the
  // registrant is NOT evidence and is never claimed.
  var WHOIS_PLACEHOLDER_RX =
    /^(n\/?a|none|unknown|not available|no name|no data|redacted.*|privacy.*|data protected.*|xxx+|test|fake|null|-+|\.+)$/i;

  function whoisInaccuracyFindings(registrarInfo, emailMx) {
    var out = [];
    var reg = (registrarInfo && registrarInfo.registrant) || null;
    if (!reg) return out;
    // Email: fires only when a mail-existence check RAN
    // and returned no mail servers for the address's
    // domain (emailMx === [] — an empty array; null or
    // undefined means no check ran and the field is
    // unjudged). The address itself is already screened:
    // vcardEmail validates its shape at extraction.
    if (reg.email) {
      var ed = String(reg.email).split("@").pop()
        .trim().toLowerCase();
      if (Array.isArray(emailMx) && emailMx.length === 0 && ed) {
        out.push({
          field: "Registrant email",
          value: reg.email,
          problem: "The email address's domain (" + ed + ") " +
            "publishes no mail servers (no MX records), so " +
            "mail to this address cannot be delivered."
        });
      }
    }
    // Phone: country-code shape and known-dead patterns.
    if (reg.phone) {
      var raw = String(reg.phone);
      var digits = raw.replace(/\D/g, "");
      // The national part of a +1 number (drop the
      // country code) gets the same placeholder test.
      var national = (digits.length === 11 &&
        digits.charAt(0) === "1") ? digits.slice(1) : digits;
      var problem = null;
      if (/^(\d)\1{5,}$/.test(digits) ||
          /^(\d)\1{6,}$/.test(national)) {
        problem = "The number is a repeated-digit placeholder.";
      } else if (digits.length < 7) {
        problem = "The number is too short to be a real " +
          "telephone number.";
      } else if (digits.length === 11 && digits.charAt(0) === "1" &&
                 digits.slice(4, 7) === "555" &&
                 /^01\d{2}/.test(digits.slice(7))) {
        // +1 NPA-555-01XX: the range reserved for
        // fictional use (NANP: area, exchange, line).
        problem = "The number sits in the 555-01XX range " +
          "reserved for fictional use.";
      } else if (digits.length === 10 &&
                 digits.slice(3, 6) === "555" &&
                 /^01\d{2}/.test(digits.slice(6))) {
        problem = "The number sits in the 555-01XX range " +
          "reserved for fictional use.";
      }
      if (problem) {
        out.push({ field: "Registrant phone", value: raw,
          problem: problem });
      }
    }
    // Address: placeholder text, or a postal code that
    // cannot belong to the stated country.
    var ad = reg.address;
    if (ad) {
      var joined = [ad.street, ad.city].filter(function (x) {
        return !!x;
      }).join(" ");
      if (joined && WHOIS_PLACEHOLDER_RX.test(joined.trim())) {
        out.push({
          field: "Registrant address",
          value: joined,
          problem: "The published address is placeholder text, " +
            "not a postal address."
        });
      }
      var cc = String(ad.country || "").trim().toUpperCase();
      var pc = String(ad.postal || "").trim();
      if (pc && (cc === "US" || cc === "USA" ||
                 cc === "UNITED STATES")) {
        if (!/^\d{5}(-\d{4})?$/.test(pc)) {
          out.push({
            field: "Registrant postal code",
            value: pc,
            problem: "Not a valid US ZIP code for the " +
              "stated country."
          });
        }
      } else if (pc && (cc === "CA" || cc === "CANADA")) {
        if (!/^[A-Za-z]\d[A-Za-z][ -]?\d[A-Za-z]\d$/.test(pc)) {
          out.push({
            field: "Registrant postal code",
            value: pc,
            problem: "Not a valid Canadian postal code for " +
              "the stated country."
          });
        }
      }
    }
    return out;
  }

  // The facts text the panel copies for the ICANN RDDS
  // Inaccuracy form: the domain, its registrar, and each
  // false field with its evidence. Plain lines, no
  // reporter details (the standing never-fill rule).
  function buildWhoisInaccuracyFacts(domain, registrarInfo,
                                     findings) {
    var L = [];
    L.push("Domain: " + (domain || "unknown"));
    if (registrarInfo && registrarInfo.registrar) {
      L.push("Registrar: " + registrarInfo.registrar);
    }
    if (registrarInfo && registrarInfo.registered) {
      L.push("Registered: " +
        String(registrarInfo.registered).slice(0, 10));
    }
    L.push("");
    L.push("The registration data published for this domain " +
      "contains the following false fields:");
    (findings || []).forEach(function (f) {
      L.push("");
      L.push(f.field + ": " + f.value);
      L.push("Why it is false: " + f.problem);
    });
    return L.join("\n");
  }

  // --- v1.0.95: the Netcraft IPFS gate -----------------
  // (thunderbird-netcraft-ipfs-gate-queued.md) Netcraft's
  // scanner sees only what its fetcher can fetch, and the
  // kits cloak against exactly that fetcher — in this
  // reporting history its scanner has never convicted a
  // plain hosted page; the one conviction was an IPFS
  // payload, because content addressed by hash cannot
  // cloak. So the Netcraft leg surfaces only when an
  // IPFS route is found in the payload URL, its redirect
  // chain, or the landing page's links. Detection is
  // plain string work over text already in hand — no
  // extra fetches beyond the lane-gating probe the user
  // already consented to (the background redirect walk
  // runs under that same opt-in — automatically since
  // v1.0.98).
  var IPFS_GATEWAY_HOSTS = [
    "ipfs.io", "dweb.link", "ipfs.inbrowser.link",
    "gateway.ipfs.io", "ipfs.infura.io",
    "cloudflare-ipfs.com", "gateway.pinata.cloud",
    "ipfs.filebase.io", "nftstorage.link", "w3s.link",
    "ipfs.eth.limo", "ipfs.4everland.io"
  ];
  var IPFS_CID_RX =
    "(?:Qm[1-9A-HJ-NP-Za-km-z]{44}|bafy[a-z2-7]{30,}|bafk[a-z2-7]{30,}|zQm[1-9A-HJ-NP-Za-km-z]{44})";

  // Pure: find an IPFS URL in a string — a page URL, a
  // redirect chain's hops joined as text, or a landing
  // page's HTML. Returns the full URL when one is found:
  // a URL on a known gateway host, any URL carrying an
  // /ipfs/<CID> path, or — for a bare /ipfs/<CID> path in
  // page text — that path resolved against baseUrl.
  // Null when no IPFS route is in the text.
  function findIpfsUrl(text, baseUrl) {
    var s = String(text || "");
    if (!s) return null;
    var urlRx = /https?:\/\/[^\s"'<>]+/gi;
    var m;
    while ((m = urlRx.exec(s)) !== null) {
      var u = m[0].replace(/[)\].,;]+$/, "");
      var host = "";
      try { host = new URL(u).hostname.toLowerCase(); }
      catch (e) {}
      if (host && IPFS_GATEWAY_HOSTS.indexOf(host) !== -1) {
        return u;
      }
      if (new RegExp("/ipfs/" + IPFS_CID_RX).test(u)) return u;
    }
    var bare = s.match(new RegExp("/ipfs/" + IPFS_CID_RX +
      "[^\\s\"'<>]*"));
    if (bare) {
      if (baseUrl) {
        try { return new URL(bare[0], baseUrl).href; }
        catch (e) {}
      }
      return "https://ipfs.io" + bare[0];
    }
    return null;
  }

  // Pure: the gate's verdict for one payload row.
  // facts = { finalUrl, pageText } from the lane-gating
  // probe of the row's link (null when no probe ran for
  // it). Returns { ipfsUrl } when an IPFS route was
  // found; { looked: true } when a probe's landing was
  // actually inspected and held none; { looked: false }
  // when nothing beyond the URL strings was examined —
  // the panel keeps the legacy lane in that case rather
  // than claiming a check that never ran.
  function netcraftGateVerdict(a, pd, facts) {
    var own = findIpfsUrl(pd && pd.url) ||
      findIpfsUrl(((pd && pd.urls) || []).join(" "));
    if (own) return { ipfsUrl: own, looked: true };
    if (facts && (facts.finalUrl || facts.pageText)) {
      var hit = findIpfsUrl(facts.finalUrl) ||
        findIpfsUrl(facts.pageText, facts.finalUrl);
      if (hit) return { ipfsUrl: hit, looked: true };
      return { ipfsUrl: null, looked: true };
    }
    return { ipfsUrl: null, looked: false };
  }

  function buildPayloadNetcraftEvidence(a, pd, opts) {
    opts = opts || {};
    if (!a || !pd) return null;
    if (pd.furnitureOnly) return null;
    if (pd.benign || dressingHitForRow(pd) ||
        popularHitForRow(pd)) return null;
    if (pd.bystander &&
        (pd.urls || []).indexOf(primaryLink(a)) === -1) {
      return null;
    }
    if (!pd.url) return null;
    var L = [];
    // The URL stands alone on its own line: glued to a
    // sentence, its trailing period would read as part
    // of the address — to Netcraft's extractor and to
    // any other. Alone, it is the text's one URL token,
    // exactly itself.
    L.push("I am reporting a phishing / fraud page that " +
      "a spam message I received sends its readers to " +
      "this address:");
    L.push(pd.url);
    L.push("I ask Netcraft to review it, block it in " +
      "its anti-phishing feeds, and pursue takedown " +
      "with the hosting provider and the domain registrar.");
    var facts = [];
    // v1.0.109 (RC15, item 4): every fact VALUE is
    // sanitized — a domain-shaped token that is not the
    // payload's own domain never reaches the text, and
    // a value the stripping empties drops its line.
    var pdDomain = String(pd.domain || "").toLowerCase();
    var brand = buildFormFieldEvidence(a, "brand");
    if (brand) {
      var safeBrand = netcraftFactValue(brand, pdDomain);
      if (safeBrand) {
        facts.push("Impersonated brand (the name the " +
          "message claims to be): " + safeBrand);
      }
    }
    var ri = pd.registrarInfo;
    if (ri && ri.registrar) {
      var safeReg = netcraftFactValue(ri.registrar, pdDomain);
      if (safeReg) facts.push("Registrar: " + safeReg);
    }
    if (ri && ri.registered) {
      facts.push("Domain registered: " +
        (isoDayStamp(ri.registered) ||
          String(ri.registered).slice(0, 10)));
    }
    if (pd.hostCloudflare) {
      facts.push("Hosting: behind Cloudflare \u2014 the " +
        "origin host is not visible from outside.");
    } else if (pd.hostInfo && pd.hostInfo.ip) {
      facts.push("Host IP address: " + pd.hostInfo.ip);
      if (pd.hostInfo.org) {
        var safeOrg = netcraftFactValue(pd.hostInfo.org,
          pdDomain);
        if (safeOrg) {
          facts.push("Host organization: " + safeOrg);
        }
      }
    }
    if (facts.length) {
      L.push("");
      L.push("Facts about the page:");
      facts.forEach(function (f) { L.push("  " + f); });
    }
    return L.join("\n");
  }

  // --- Platform domains (v1.0.96) ------------------------
  // Some payload links do not land on a domain the
  // operation registered — they land on a TENANT resource
  // of a platform: a storage bucket, a Pages site, a
  // serverless app. The registrable domain (googleapis
  // .com, amazonaws.com, github.io...) belongs to the
  // platform, its registrar is the platform's corporate
  // registrar, and a registrar complaint against it is a
  // dead letter: the registrar cannot act on a tenant,
  // and the age framing ("a compromise rather than a
  // throwaway registration") is false — nothing was
  // compromised; a tenant account is abusing the
  // platform. Michael's live RC01 test proved it: the
  // neurons spam's bucket on storage.googleapis.com got
  // a registrar complaint to MarkMonitor about
  // googleapis.com. A platform row therefore gets NO
  // registrar lane; the platform's own abuse lane stands
  // in its place (tracePayloadDomain / payloadRowEl).
  //
  // Matching is by DOT-BOUNDARY suffix against the host:
  // the host must equal the suffix or end in "." +
  // suffix, so "evilgoogleapis.com" and
  // "googleapis.com.evil.com" are NOT platform hosts.
  // lane: the HYPER_FORM_HINTS key for the platforms the
  // codebase already drives a form lane for (Google
  // Cloud / AWS / Azure), "cloudflare" for Cloudflare's
  // tenant suffixes (the payload Cloudflare evidence is
  // that lane), or null — platforms with no form lane in
  // the codebase, where the panel names the platform and
  // its own abuse channel carries the report. tenant /
  // resource word the row's line and the form evidence:
  // what the link is on the platform, and what the
  // platform acts on.
  var PLATFORM_HOSTS = [
    // pick (ported from the original extension, v1.0.97): the
    // service the platform row's OWN resource takes on
    // Google's cloud_platform_report form. The sender-host
    // lane keeps its Compute Engine pick (HYPER_FORM_HINTS
    // in the panel) — that lane reports the sending VM;
    // these rows report the tenant resource, and the pick
    // follows it.
    { suffix: "googleapis.com", name: "Google Cloud",
      lane: "google", tenant: "bucket/page",
      resource: "Storage bucket", pick: "Cloud Storage" },
    { suffix: "appspot.com", name: "Google Cloud",
      lane: "google", tenant: "hosted app",
      resource: "App Engine app", pick: "App Engine" },
    { suffix: "firebaseapp.com", name: "Google Cloud",
      lane: "google", tenant: "hosted app",
      resource: "Firebase project", pick: "Firebase" },
    // Google's share/content domains (ported from the
    // original extension, v1.0.97): a share link is a tenant
    // resource of Google's sharing platform, and its
    // registrar (MarkMonitor, Google's corporate
    // registrar) cannot act on shared content — proven
    // live Dec 1 2026, when a registrar complaint about
    // share.google drew an 11-minute template deflection.
    // These rows take the Drive abuse lane instead: the
    // abuse page MarkMonitor's own reply named for
    // phishing / spam in shared content.
    { suffix: "share.google", name: "Google",
      lane: "drive", tenant: "share link",
      resource: "Share link",
      abuseUrl: "https://support.google.com/drive/answer/2463296" },
    { suffix: "drive.google.com", name: "Google",
      lane: "drive", tenant: "shared file",
      resource: "Shared file",
      abuseUrl: "https://support.google.com/drive/answer/2463296" },
    { suffix: "docs.google.com", name: "Google",
      lane: "drive", tenant: "shared document",
      resource: "Shared document",
      abuseUrl: "https://support.google.com/drive/answer/2463296" },
    { suffix: "amazonaws.com",
      name: "Amazon Web Services", lane: "aws",
      tenant: "bucket/page", resource: "S3 bucket" },
    { suffix: "cloudfront.net",
      name: "Amazon Web Services", lane: "aws",
      tenant: "distribution",
      resource: "CloudFront distribution" },
    { suffix: "blob.core.windows.net",
      name: "Microsoft Azure", lane: "azure",
      tenant: "storage account",
      resource: "Storage account" },
    { suffix: "azurewebsites.net", name: "Microsoft Azure",
      lane: "azure", tenant: "hosted site",
      resource: "App Service site" },
    { suffix: "github.io", name: "GitHub Pages",
      lane: null, tenant: "Pages site",
      resource: "Pages site" },
    { suffix: "gitlab.io", name: "GitLab Pages",
      lane: null, tenant: "Pages site",
      resource: "Pages site" },
    { suffix: "netlify.app", name: "Netlify", lane: null,
      abuseEmail: "fraud@netlify.com",
      tenant: "hosted site", resource: "Site" },
    { suffix: "vercel.app", name: "Vercel", lane: null,
      tenant: "hosted site", resource: "Deployment" },
    { suffix: "workers.dev", name: "Cloudflare",
      lane: "cloudflare", tenant: "Worker",
      resource: "Worker" },
    { suffix: "pages.dev", name: "Cloudflare",
      lane: "cloudflare", tenant: "Pages site",
      resource: "Pages site" },
    { suffix: "r2.dev", name: "Cloudflare",
      lane: "cloudflare", tenant: "bucket",
      resource: "R2 bucket" },
    { suffix: "supabase.co", name: "Supabase", lane: null,
      tenant: "hosted project", resource: "Project" },
    { suffix: "herokuapp.com", name: "Heroku", lane: null,
      tenant: "hosted app", resource: "App" }
  ];

  // Pure: the platform a host belongs to, or null. The
  // returned object is a fresh copy — callers may hold it
  // on a row without touching the table.
  // v1.0.96 (RC01): first-party brand tracker hosts —
  // the brand's OWN email-tracking infrastructure, which
  // phishers abuse as a click wrapper: the message's
  // link passes through the tracker (so the brand's
  // click stats record it) on its way to the payload.
  // The tracker domain is the brand's real production
  // infrastructure, not part of the fraud operation, so
  // a payload row whose links ride one gets NO registrar
  // or host takedown lanes — the panel stands those legs
  // down and says why.
  //
  // v1.0.96 (RC02): the stand-down generalizes into the
  // DRESSING rule. RC01's live test proved the pattern
  // is wider than trackers: the same Oracle phish linked
  // a LinkedIn company page and a Facebook page (platform
  // dressing) and a Trend Micro urlprotect URL (a
  // link-protection wrapper), and every one of those
  // domains took full Registrar/Host takedown lanes —
  // the wrong framing in each case: the platform or
  // wrapper did not send the spam and does not host the
  // phish; the message merely links through it or at it.
  // DRESSING_HOSTS is the one list now: kind "tracker"
  // (a brand's own email-tracking host), "wrapper" (a
  // security vendor's link-protection redirector), or
  // "platform" (a major platform's own domain, linked
  // at for set dressing). The list stays deliberately
  // small — an entry joins it only when a live case
  // proves the pattern, never on speculation. (The
  // codebase names no other wrapper family anywhere —
  // no Proofpoint/Mimecast-style redirector appears in
  // it — so none was added.) Suffix match, the
  // platformForHost shape: the listed host itself or
  // any subdomain of it.
  var DRESSING_HOSTS = [
    { suffix: "notification.intuit.com",
      name: "Intuit", kind: "tracker" },
    { suffix: "trendmicro.com", labelEndsWith: "urlprotect",
      name: "Trend Micro", kind: "wrapper" },
    { suffix: "linkedin.com",
      name: "LinkedIn", kind: "platform" },
    { suffix: "facebook.com",
      name: "Facebook", kind: "platform" },
    // v1.0.99 respin (Michael's Dec 26 2026 live
    // specimen): IPTV spam linking wa.me/<number>,
    // redirecting to api.whatsapp.com/send/?phone=...
    // — WhatsApp's own click-to-chat service, abused.
    // The number is the spammer's; nothing at WhatsApp
    // is compromised, and a registrar complaint naming
    // whatsapp.com (the panel built one, compromise
    // wording and all) is a false report. Platform
    // dressing, both spellings: the short wa.me door
    // and the whatsapp.com service behind it.
    { suffix: "whatsapp.com",
      name: "WhatsApp", kind: "platform" },
    { suffix: "wa.me",
      name: "WhatsApp", kind: "platform" }
  ];

  // The WhatsApp stand-down truth, one copy for every
  // surface that folds a WhatsApp row (direct wa.me
  // payload row, benign walk destination, a redirector
  // that lands there). The generic dressing one-liner
  // ("platform dressing, no complaint prepared") does
  // not say WHY, and the why is the whole point: the
  // service is legitimate, the number is the abuse,
  // and the only report door is inside WhatsApp
  // itself. Fold copy only — no button, no lane.
  var WHATSAPP_STANDDOWN_NOTE =
    "this link abuses WhatsApp\u2019s own click-to-chat " +
    "service. The number in the link is the " +
    "spammer\u2019s WhatsApp number \u2014 WhatsApp (Meta) " +
    "is not the villain here, and its registrar " +
    "can\u2019t help. The number can be reported inside " +
    "WhatsApp itself (in-app Report/Block). No " +
    "complaint prepared against WhatsApp.";

  // Pure: is this host/domain one of WhatsApp's two
  // doors (whatsapp.com or wa.me, subdomains included)?
  function isWhatsAppHost(host) {
    var h = String(host == null ? "" : host).toLowerCase()
      .trim().replace(/:\d+$/, "").replace(/\.$/, "")
      .replace(/^www\./, "");
    return h === "whatsapp.com" || h === "wa.me" ||
      h.slice(-13) === ".whatsapp.com" ||
      h.slice(-6) === ".wa.me";
  }

  // Pure: the dressing entry a host matches, or null.
  // The plain entries match the listed host or any
  // subdomain of it. An entry with labelEndsWith (the
  // urlprotect wrapper: its regional hosts glue the
  // service name into the last label with a hyphen —
  // cas5-0-urlprotect.trendmicro.com, the live case's
  // exact shape) additionally requires the label
  // directly above the suffix to end with that string,
  // so the vendor's ordinary hosts (www.trendmicro.com)
  // never match.
  function dressingForHost(host) {
    if (!host) return null;
    for (var j = 0; j < DRESSING_HOSTS.length; j++) {
      var t = DRESSING_HOSTS[j];
      if (t.labelEndsWith) {
        if (host.length <= t.suffix.length + 1) continue;
        if (host.slice(host.length - t.suffix.length - 1) !==
            "." + t.suffix) continue;
        var above = host.slice(0,
          host.length - t.suffix.length - 1);
        var lastLabel = above.split(".").pop();
        if (lastLabel === t.labelEndsWith ||
            (lastLabel.length > t.labelEndsWith.length &&
             lastLabel.slice(lastLabel.length -
               t.labelEndsWith.length) === t.labelEndsWith)) {
          return t;
        }
        continue;
      }
      if (host === t.suffix ||
          (host.length > t.suffix.length + 1 &&
           host.slice(host.length - t.suffix.length - 1) ===
             "." + t.suffix)) {
        return t;
      }
    }
    return null;
  }

  // Pure: the dressing domain a set of message URLs
  // rides, if any — the first URL whose host matches a
  // DRESSING_HOSTS entry (the listed host or a
  // subdomain of it). Returns { name, kind, host } or
  // null. The panel stands a dressing row's Registrar,
  // Host, Platform and WHOIS legs down and renders one
  // plain note in their place.
  function dressingForUrls(urls) {
    if (!urls || !urls.length) return null;
    for (var i = 0; i < urls.length; i++) {
      var host = hostOfUrl(urls[i]);
      if (!host) continue;
      var t = dressingForHost(host);
      if (t) return { name: t.name, kind: t.kind, host: host };
    }
    return null;
  }

  // Pure: the brand tracker a set of message URLs rides,
  // if any — the RC01 shape, kept for its pins: the
  // tracker-kind slice of the dressing rule. Returns
  // { brand, host } or null.
  function brandTrackerForUrls(urls) {
    if (!urls || !urls.length) return null;
    for (var i = 0; i < urls.length; i++) {
      var host = hostOfUrl(urls[i]);
      if (!host) continue;
      var t = dressingForHost(host);
      if (t && t.kind === "tracker") {
        return { brand: t.name, host: host };
      }
    }
    return null;
  }

  // --- Builder-level stand-down guard (v1.0.99 respin,
  // Dec 26 2026 WhatsApp specimen) ----------------------
  // The panel folding a dressing row is presentation;
  // the builders are where a false complaint is BORN.
  // A dressing/platform domain must never become the
  // subject of a registrar/host complaint or its
  // evidence — compromise wording included — no matter
  // which caller asks. These predicates are the one
  // test every payload/link/sender builder runs first.
  // (Function declarations: hoisted, so builders above
  // this point in the file call them safely; the lists
  // they read are assigned at load, before any call.)

  // Pure: the dressing hit for one payload row, from
  // its host, its URLs, or its domain — in that order,
  // because the wrapper/tracker entries match on the
  // host/URL shape, not the registrable domain
  // (cas5-0-urlprotect.trendmicro.com is dressing;
  // trendmicro.com alone is not).
  function dressingHitForRow(pd) {
    if (!pd) return null;
    var byHost = dressingForHost(
      String(pd.host || "").toLowerCase());
    if (byHost) return byHost;
    var urls = (pd.urls && pd.urls.length)
      ? pd.urls : (pd.url ? [pd.url] : []);
    var byUrl = dressingForUrls(urls);
    if (byUrl) return byUrl;
    return dressingForHost(
      String(pd.domain || "").toLowerCase());
  }

  // Pure: a payload row whose registrar/host lanes
  // stand down at the builder level — a dressing row,
  // a benign walk destination (pd.benign: the walk
  // proved the destination is a major platform), or a
  // platform tenant row (its own platform lane is the
  // door; registrar/host letters name the platform).
  // Callers that ARE the platform lane use the
  // dressing-only test instead (dressingHitForRow):
  // a Drive share row is benign-listed by domain
  // (google.com) and its platform evidence is the
  // legitimate report.
  function payloadRowStoodDown(pd) {
    if (!pd) return false;
    if (pd.benign || pd.platform) return true;
    if (dressingHitForRow(pd)) return true;
    // Popularity stand-down: a Tranco top-5,000
    // destination (telegram.org, paypal.com) takes no
    // registrar/host complaint either. Tenant
    // platform rows never reach here as popular —
    // popularHitForRow exempts them.
    return !!popularHitForRow(pd);
  }

  // Pure: the dressing hit for a host record (the link
  // lane's w: { domain, url, ... }) or a bare
  // host/domain string.
  function dressingHitForHostRecord(w) {
    if (!w) return null;
    if (typeof w === "string") {
      return dressingForHost(w.toLowerCase()) ||
        popularStandDownForHost(w);
    }
    var byDomain = dressingForHost(
      String(w.domain || "").toLowerCase());
    if (byDomain) return byDomain;
    if (w.host) {
      var byHost = dressingForHost(
        String(w.host).toLowerCase());
      if (byHost) return byHost;
    }
    if (w.url) {
      var byUrl = dressingForUrls([w.url]);
      if (byUrl) return byUrl;
    }
    // Popularity stand-down, same door: the link
    // lands on a popular legitimate site (or its
    // first-party service subdomain), so no host
    // complaint names it. Tenant hosts are exempt
    // inside popularStandDownForHost.
    return popularStandDownForHost(w.host || "") ||
      (w.url ? popularStandDownForHost(hostOfUrl(w.url)) : null) ||
      popularStandDownForHost(w.domain || "");
  }

  // Pure: the sender-domain form — a From domain that
  // is dressing (facebook.com, whatsapp.com, a brand
  // tracker host) or a platform tenant suffix
  // (storage.googleapis.com) never takes a registrar
  // or website-host complaint naming it: the domain
  // is the platform's, and the age/compromise framing
  // would be false on its face. The mail lane (the
  // sending IP's desk) is untouched — that desk is
  // who actually sent the message.
  function senderDomainStoodDown(a) {
    if (!a || !a.senderDomain) return false;
    var sd = String(a.senderDomain).toLowerCase()
      .replace(/\.$/, "");
    if (dressingForHost(sd)) return true;
    if (platformForHost(sd)) return true;
    // A popular legitimate From domain (paypal.com
    // spoofed or merely unwanted) takes no registrar
    // or website-host complaint naming it either.
    return !!popularStandDownForHost(sd);
  }

  function platformForHost(host) {
    var h = String(host == null ? "" : host).toLowerCase()
      .trim().replace(/:\d+$/, "").replace(/\.$/, "");
    if (!h || h.indexOf(".") === -1) return null;
    for (var i = 0; i < PLATFORM_HOSTS.length; i++) {
      var p = PLATFORM_HOSTS[i];
      if (h === p.suffix ||
          (h.length > p.suffix.length + 1 &&
           h.slice(h.length - p.suffix.length - 1) ===
             "." + p.suffix)) {
        return { name: p.name, lane: p.lane,
          suffix: p.suffix, tenant: p.tenant,
          resource: p.resource,
          abuseUrl: p.abuseUrl || null,
          abuseEmail: p.abuseEmail || null,
          pick: p.pick || null };
      }
    }
    return null;
  }

  // Pure: the tenant resource a payload URL names on its
  // platform — the bucket / account / site the abuse
  // report has to identify, because the platform acts on
  // the resource, not on its domain. Virtual-hosted
  // style (<bucket>.storage.googleapis.com,
  // <bucket>.s3.<region>.amazonaws.com,
  // <account>.blob.core.windows.net) carries it in the
  // host labels ahead of the trailing service label;
  // path style (storage.googleapis.com/<bucket>/...,
  // s3.<region>.amazonaws.com/<bucket>/...) carries it
  // as the first path segment. Null when neither shape
  // yields one.
  function platformResourceName(pd) {
    if (!pd || !pd.platform) return null;
    // The Drive lane (ported from the original extension,
    // v1.0.97): a share link's identity is its token,
    // buried in the URL's query — there is no tenant
    // NAME to extract, and guessing one from the path
    // would invent a resource that doesn't exist. The
    // evidence names the full URL instead.
    if (pd.platform.lane === "drive") return null;
    var host = String(pd.host || "").toLowerCase()
      .replace(/\.$/, "");
    var suffix = pd.platform.suffix;
    var seg = null;
    var m = String(pd.url || "").match(
      /^[a-z][a-z0-9+.-]*:\/\/[^\/]+\/([^\/\?#]+)/i);
    if (m) {
      try { seg = decodeURIComponent(m[1]); }
      catch (e) { seg = m[1]; }
    }
    if (host.length > suffix.length + 1 &&
        host.slice(host.length - suffix.length - 1) ===
          "." + suffix) {
      var labels = host
        .slice(0, host.length - suffix.length - 1)
        .split(".");
      // The resource label(s) lead; a service label
      // (storage, s3, s3-<region>) follows them — or
      // leads alone on the canonical service host
      // (storage.googleapis.com, s3.<region>.amazonaws
      // .com), in which case the resource rides in the
      // path instead.
      for (var i = 0; i < labels.length; i++) {
        if (labels[i] === "storage" || labels[i] === "s3" ||
            /^s3-/.test(labels[i])) {
          return i === 0
            ? seg : labels.slice(0, i).join(".");
        }
      }
      return labels.join(".");
    }
    return seg;
  }

  // The PLATFORM lane's evidence for a payload row: the
  // form text for the platform's own abuse desk (the
  // Google Cloud / AWS / Azure desks the hyperscaler
  // form lanes drive), built from the payload URL and
  // naming the tenant resource. The framing is the
  // tenant truth: the platform domain is legitimate
  // infrastructure; this tenant's content is the abuse.
  // The evidence tail is the shared one (message facts,
  // the redirect chain when the walk found the row, the
  // full headers, the defanged body). Null without a
  // platform row or a URL to report.
  function buildPayloadPlatformEvidence(a, pd) {
    if (!a || !pd || !pd.platform || !pd.url) return null;
    if (pd.furnitureOnly) return null;
    if (dressingHitForRow(pd)) return null;
    var plat = pd.platform;
    var L = [];
    L.push("A spam / fraud message I received sends its " +
      "readers to a page hosted on " + plat.name + ": " +
      pd.url + ". The address is a tenant " + plat.tenant +
      " on the platform \u2014 the platform domain itself " +
      "is legitimate infrastructure, and its registrar " +
      "cannot act on a tenant. The abuse is this " +
      "tenant's content. Please investigate and remove " +
      "the abusive content / suspend the tenant resource.");
    L.push("");
    L.push("Platform: " + plat.name);
    L.push("Advertised page: " + pd.url);
    var res = platformResourceName(pd);
    if (res) {
      L.push((plat.resource || "Tenant resource") +
        ": " + res);
    }
    L.push("Domain: " + (pd.domain || "unknown"));
    if (pd.viaRedirect) {
      var vrP = pd.viaRedirect;
      L.push("Reached by redirect from " +
        (vrP.parentDomain || "the message's link domain") +
        " \u2014 redirect chain:");
      (vrP.chain || []).forEach(function (u) {
        L.push("  - " + u);
      });
    }
    L.push("From: " + (a.from || "unknown"));
    L.push("Subject: " + (a.subject || "unknown"));
    L.push("Date/time received (UTC): " +
      utcStamp(effectiveDate(a)));
    if (a.ip) L.push("Sending IP: " + a.ip);
    L.push("");
    complaintEvidenceTail(L, a, {});
    return L.join("\n");
  }

  // The PLATFORM lane as an EMAIL complaint (v1.0.97:
  // ported from the Gmail build's 1.0.90 RC11): a platform whose table entry carries
  // an abuseEmail (Netlify — fraud@netlify.com, the
  // address Michael supplied Dec 21 2026) gets a normal
  // email lane on its payload row, built like the other
  // email complaints: the greeting, the do-not-forward
  // notice (a platform desk forwards a complaint to its
  // tenant as routinely as a host forwards to its
  // customer — the RC07 terms), the tenant framing, the
  // facts, the shared evidence tail, and the ask. The
  // form evidence above stays the form lanes' text;
  // this is its letter-shaped sibling. Null without a
  // platform row, an abuseEmail, or a URL to report.
  function buildPayloadPlatformComplaint(a, pd) {
    if (!a || !pd || !pd.platform ||
        !pd.platform.abuseEmail || !pd.url) return null;
    if (pd.furnitureOnly) return null;
    if (dressingHitForRow(pd)) return null;
    var plat = pd.platform;
    var L = [];
    L.push("Hello Abuse Team,");
    L.push("");
    pushDoNotForward(L);
    L.push("");
    L.push("A spam / fraud message I received sends its " +
      "readers to a page hosted on " + plat.name + ": " +
      pd.url + ". The address is a tenant " + plat.tenant +
      " on the platform \u2014 the platform domain itself " +
      "is legitimate infrastructure, and its registrar " +
      "cannot act on a tenant. The abuse is this " +
      "tenant's content.");
    L.push("");
    L.push("Platform: " + plat.name);
    L.push("Advertised page: " + pd.url);
    var res = platformResourceName(pd);
    if (res) {
      L.push((plat.resource || "Tenant resource") +
        ": " + res);
    }
    L.push("Domain: " + (pd.domain || "unknown"));
    if (pd.viaRedirect) {
      var vrP = pd.viaRedirect;
      L.push("Reached by redirect from " +
        (vrP.parentDomain || "the message's link domain") +
        " \u2014 redirect chain:");
      (vrP.chain || []).forEach(function (u) {
        L.push("  - " + u);
      });
    }
    L.push("From: " + (a.from || "unknown"));
    L.push("Subject: " + (a.subject || "unknown"));
    L.push("Date/time received (UTC): " +
      utcStamp(effectiveDate(a)));
    if (a.ip) L.push("Sending IP: " + a.ip);
    L.push("");
    complaintEvidenceTail(L, a, {});
    L.push("Please investigate and remove the abusive " +
      "content / suspend the tenant resource. Thank you.");
    return {
      to: plat.abuseEmail,
      subject: "Abuse complaint \u2014 fraud page at " +
        (pd.domain || "unknown") + " on " + plat.name,
      body: L.join("\n")
    };
  }

  // Trace ONE payload domain: domain RDAP for the
  // registrar lane, websiteHostFor for the host lane —
  // the same two lookups traceSenderDomain runs for the
  // From domain, scoped to this domain. The host leg
  // mirrors runLaneGating's link treatment: a host that
  // resolves to the mail lane's own IP and abuse desk is
  // flagged, not duplicated (one desk, one complaint);
  // a front-door address marks the host hidden, with the
  // Cloudflare question asked the same way the link lane
  // asks it (cloudflareViaFor over the fresh verdict and
  // the resolved address). NEVER rejects.
  function tracePayloadDomain(a, entry, opts) {
    opts = opts || {};
    var domain = String(entry.domain || "").toLowerCase()
      .replace(/\.$/, "");
    var host = String(entry.host || domain).toLowerCase()
      .replace(/\.$/, "");
    var pd = emptyPayloadRow(domain);
    pd.host = host;
    pd.url = entry.url || null;
    pd.urls = entry.urls || (entry.url ? [entry.url] : []);
    // v1.0.98: redirect-walk entries carry no verdict
    // (the walk followed a click to get them — they are
    // pages by construction); extraction entries carry
    // payloadDomainList's.
    pd.furnitureOnly = !!entry.furnitureOnly;
    pd.viaRedirect = opts.viaRedirect || null;
    // v1.0.99 respin (WhatsApp specimen): the dressing
    // verdict rides on the row and closes every lane
    // at build time — registrar form lane, complaints,
    // evidence, host leg, platform leg. The traced
    // facts (registrarInfo, hostInfo) stay as evidence;
    // the panel folds the row into Blocked lanes with
    // the reason. Before this, the trace BUILT the
    // dressing row's registrar/host complaints and
    // only the panel's fold kept them off the screen.
    var dressing = dressingHitForRow(pd);
    if (dressing) pd.dressing = dressing;
    // Popularity verdict, same lane closure. A tenant
    // platform row is exempt inside popularHitForRow,
    // so scammer.pages.dev & kin keep their lanes.
    var popular = popularHitForRow(pd);
    if (popular) pd.popular = popular;
    // v1.0.96: a payload host on a platform suffix makes
    // the row a PLATFORM row — the registrar lane is a
    // dead letter there (see PLATFORM_HOSTS), so no
    // domain RDAP is fetched and no registrar lane is
    // built for it below; the platform's own lane stands
    // in its place, and its form evidence is URL-built,
    // ready now. The host leg traces exactly as before.
    var platform = platformForHost(host) ||
      platformForHost(domain);
    if (platform) {
      pd.platform = platform;
      // A furniture-only row on a platform suffix (an
      // image the platform happens to host) gets no
      // platform evidence either: the evidence names the
      // row's URL as the advertised page, and furniture
      // is never that.
      if (!pd.furnitureOnly && !dressing) {
        pd.platformFormEvidence =
          buildPayloadPlatformEvidence(a, pd);
        // v1.0.97 (the Gmail build's 1.0.90 RC11): a
        // platform with an abuseEmail in the table
        // (Netlify) also gets its email complaint here —
        // the row's email lane, built beside the form
        // evidence. The builder itself stands down for
        // platforms with no abuse address.
        pd.platformComplaint =
          buildPayloadPlatformComplaint(a, pd);
      }
    }
    function finishHost(info) {
      if (info) {
        info.domain = domain;
        info.url = pd.url || info.url || null;
        pd.hostInfo = info;
        // Furniture-only row: the host facts stay on the
        // row as evidence, but no host lane of any kind
        // is built — not the letter, not the form kit,
        // not the Cloudflare path. The domain hosts a
        // picture the message borrowed, not a page it
        // sends its readers to.
        if (pd.furnitureOnly) return pd;
        // v1.0.97 (the Gmail build's v1.0.129, carried
        // with the RC11 Netlify cut): a PLATFORM row's
        // host lane stands down too. The platform leg is
        // the row's one lane — the platform's own desk
        // is the door for a tenant resource. The host
        // facts stay on the row as evidence; no host
        // letter, form kit, Cloudflare path or hidden
        // verdict is built for a platform row.
        if (pd.platform) return pd;
        // Dressing row: same stand-down as platform —
        // no host letter, form kit, Cloudflare path or
        // hidden verdict names the platform's service.
        if (dressing) return pd;
        if (popular) return pd;
        if (isFrontDoorIp(info.ip)) {
          pd.hostHidden = true;
          return cloudflareFrontedFor(host)
            .catch(function () { return null; })
            .then(function (v) {
              var via = cloudflareViaFor(info, v);
              if (via) {
                pd.hostCloudflare = {
                  host: host, domain: domain, via: via
                };
              }
              return pd;
            });
        }
        if (a.ip && info.ip === a.ip && info.abuse && a.abuse &&
            String(info.abuse).toLowerCase() ===
              String(a.abuse).toLowerCase()) {
          pd.hostIsMailDesk = true;
        } else if (pd.bystander &&
            (pd.urls || []).indexOf(primaryLink(a)) === -1) {
          // Bystander row, and the message's lead link is
          // not on it: the host facts stay on the row as
          // evidence, but no letter is built against the
          // brand's own host.
        } else {
          pd.hostComplaint = buildPayloadHostComplaint(a, pd);
          pd.hostFormEvidence =
            buildPayloadHostFormEvidence(a, pd);
        }
      }
      return pd;
    }
    return Promise.all([
      platform ? Promise.resolve(null)
        : fetchDomainRdap(domain),
      websiteHostFor(host)
    ]).then(function (rs) {
      var ri = parseDomainRdap(rs[0]);
      ri.freshness = ri.registered
        ? domainFreshness(ri.registered, effectiveDate(a))
        : null;
      pd.registrarInfo = ri;
      // v1.0.95 (false-WHOIS lane): the registrant email's
      // mail-existence verdict for this row, same shape
      // as the sender trace's — an array (empty = no
      // mail servers) or null when no lookup ran. The
      // rest of the row build chains behind it so the
      // panel reads a settled value.
      var pdMxP = Promise.resolve(null);
      if (ri.registrant && ri.registrant.email) {
        var pdEd = String(ri.registrant.email).split("@").pop()
          .trim().toLowerCase();
        if (pdEd && pdEd.indexOf(".") !== -1) {
          pdMxP = mxHostDomains(pdEd)
            .catch(function () { return null; });
        }
      }
      return pdMxP.then(function (mx) {
        pd.registrantEmailMx = mx;
      // The brand-bystander verdict (payloadDomainBystander,
      // the Dec 4 2026 DocuSign lesson): a row for the
      // impersonated brand's own established domain, caught
      // in the copied template's furniture links. Its
      // registrar lane closes here — complaint, form lane
      // and form evidence alike; finishHost closes the host
      // lane too unless the row carries the lead link.
      pd.bystander = !platform &&
        payloadDomainBystander(a, pd);
      if (!platform && !pd.bystander && !pd.furnitureOnly &&
          !dressing && !popular) {
        pd.registrarFormLane = registrarFormLaneFor(ri);
        pd.registrarComplaint =
          buildPayloadRegistrarComplaint(a, pd);
        if (pd.registrarFormLane) {
          pd.registrarFormEvidence =
            buildPayloadRegistrarFormEvidence(a, pd);
          pd.registrarShortEvidence =
            buildPayloadRegistrarShortEvidence(a, pd);
        }
      }
        if (!rs[1] && host !== domain) {
          return websiteHostFor(domain)
            .then(function (i2) { return finishHost(i2); });
        }
        return finishHost(rs[1]);
      });
    }).catch(function () { return pd; });
  }

  // The panel-facing payload trace: fills a.payloadDomains
  // with one row per distinct payload domain — the
  // sender's own registrable domain as a covered marker
  // (no fetches, no lanes), the rest traced, capped at
  // PAYLOAD_DOMAIN_CAP traced domains. Resolves the
  // analysis; NEVER rejects — any failure leaves the rows
  // it managed to build, exactly the domain trace's
  // garnish discipline.
  function tracePayloadDomains(a) {
    if (!a) return Promise.resolve(a);
    var groups = payloadDomainList(a);
    var senderRg = senderRegistrableDomain(a);
    var rows = [];
    var jobs = [];
    var traced = 0;
    groups.forEach(function (g) {
      if (senderRg && g.domain === senderRg) {
        var covered = emptyPayloadRow(g.domain);
        covered.host = g.host;
        covered.url = g.url;
        covered.urls = g.urls;
        covered.coveredBySender = true;
        rows.push(covered);
        return;
      }
      if (traced >= PAYLOAD_DOMAIN_CAP) return;
      traced++;
      jobs.push(tracePayloadDomain(a, g)
        .then(function (pd) { rows.push(pd); }));
    });
    return Promise.all(jobs).then(function () {
      var order = {};
      groups.forEach(function (g, i) { order[g.domain] = i; });
      rows.sort(function (x, y) {
        return (order[x.domain] || 0) - (order[y.domain] || 0);
      });
      a.payloadDomains = rows;
      return a;
    }).catch(function () {
      a.payloadDomains = a.payloadDomains || rows;
      return a;
    });
  }

  // Major platforms a redirect can legitimately land on —
  // the decoy hop (the eyefix case's fourth link went to
  // instagram.com). A walk that ends on one of these has
  // found set dressing, not infrastructure: the panel
  // shows the destination, with NO complaint lanes. The
  // mailbox-provider whitelist counts as benign too.
  var REDIRECT_BENIGN_DOMAINS = [
    "instagram.com", "facebook.com", "fb.com", "twitter.com",
    "x.com", "youtube.com", "youtu.be", "google.com",
    "apple.com", "microsoft.com", "amazon.com",
    "linkedin.com", "tiktok.com", "pinterest.com",
    "reddit.com", "wikipedia.org", "github.com",
    // WhatsApp (Dec 26 2026 specimen): a walk landing
    // on api.whatsapp.com has found the click-to-chat
    // service, not reportable infrastructure — benign
    // destination, lane-less row, WhatsApp fold note.
    "whatsapp.com", "wa.me"
  ];

  function isBenignRedirectDomain(domain) {
    var d = registrableDomain(domain || "");
    if (!d) return false;
    if (REDIRECT_BENIGN_DOMAINS.indexOf(d) !== -1) return true;
    return whitelisted(d);
  }

  // --- Popularity stand-down (v1.0.99 respin, Dec 26
  // 2026, Michael's call: "Build the popularity
  // stand-down") --------------------------------------
  // The dressing list is hand-kept and deliberately
  // small; it cannot name every legitimate service a
  // spam link abuses (WhatsApp click-to-chat was the
  // specimen that proved it). The general rule: a
  // destination/link-host domain on the Tranco
  // top-5,000 list is a popular legitimate site — its
  // registrar cannot help, its host is not hosting a
  // fraud page, and a complaint naming it (compromise
  // wording included) is a false report. Registrar
  // lane never fires, host lane stands down, no
  // "report this one" heading; the fold says why, and
  // the sender / FTC / Safe Browsing lanes remain.
  //
  // Source: Tranco top-1m list dated 2026-12-25
  // (tranco-list.eu), top 5,000 registrable domains,
  // bundled offline below as one sorted space-joined
  // string — no lookup, nothing leaves the machine.
  // Cutoff: 5,000 covers the major platforms and
  // services a spam link plausibly abuses
  // (whatsapp.com #62, bit.ly #121, telegram.org
  // #163, paypal.com #184 in this list) at ~68 KB
  // raw; deeper ranks turn into ordinary commercial
  // sites where a registrar/host complaint can be
  // legitimate and a false stand-down costs a real
  // report. The hand-kept DRESSING_HOSTS list stays
  // as belt-and-braces beside it.
  //
  // Rule (matched with the Gmail build): the
  // registrable domain is in the set AND the host is
  // the registrable domain itself or a single-label
  // first-party service subdomain of it
  // (api.whatsapp.com, www.paypal.com). Tenant
  // platform rows are exempt — a host matching a
  // PLATFORM_HOSTS tenant suffix (scammer.pages.dev,
  // a netlify.app site, drive.google.com,
  // storage.googleapis.com) is a tenant resource and
  // keeps its platform/host lanes even though
  // google.com / googleapis.com / amazonaws.com sit
  // at the top of the list. A deeper user-content
  // subdomain (a.b.popular.com) is not covered: it
  // may itself be the scam page, and its host lane
  // stands; Safe Browsing remains either way.
  var POPULAR_DOMAINS_TEXT =
    "100.app 10086.cn 10jqka.com.cn 126.net 163.com 163img.com 163jiasu.com 166.com 1688.com " +
    "17track.net 180yhss.com 189.cn 18comic.vip 1c.ru 1drv.com 1drv.ms 1mg.com 1nto.com 1password.com " +
    "1rx.io 1x-cricketwin2.com 20min.ch 20minutes.fr 20minutos.es 24h.com.vn 257.cz 2cnt.net 2gis.com " +
    "2gis.ru 2mdn.net 2o7.net 2osb.com 33across.com 360.cn 360safe.com 360totalsecurity.com " +
    "360yield.com 365scores.com 3bmeteo.com 3ds.com 3gppnetwork.org 3lift.com 48j.uk 4dex.io " +
    "4dvertible.com 4shared.com 4wps.net 500px.com 51.la 58.com 5movierulz.academy " +
    "5movierulz.delivery 5movierulz.dentist 5movierulz.diamonds 5movierulz.directory " +
    "5movierulz.financial 5movierulz.furniture 5movierulz.green 5movierulz.holdings " +
    "5movierulz.recipes 5movierulz.supplies 5movierulz.works 6sc.co 7hyy.com 8slp.net 91porna.com " +
    "9ffyu1g9c.com a-ads.com a-mo.net a-msedge.net a-mx.com a.co a1q7.net a2hosting.com a2z.com " +
    "aa.com aa.com.tr aaa.com aadrm.com aajtak.in aaplimg.com aarki.net aarp.org abb.com abc.com " +
    "abc.es abc.net.au abcnews.com abebooks.com ably.io ably.net about.com about.me aboutads.info " +
    "aboutamazon.com aboutcookies.org abovedomains.com abril.com.br absher.sa abtasty.com " +
    "academia.edu acast.com accenture.com accor.com accuweather.com acesso.gov.br acint.net acm.org " +
    "acoustic-adm.com acrobat.com acronis.com acs.org acsechocaptiveportal.com action.com " +
    "actionverb.com activision.com activtrak.net actu.fr acuityplatform.com ad-contents.jp " +
    "ad-delivery.net ad-score.com ad-tech.ru ad.gt ad.nl adaether.com adblockplus.org addthis.com " +
    "addtoany.com adentifi.com adform.net adfox.ru adfuse-ssp.com adglare.net adgrx.com " +
    "adguard-vpn.online adguard.com adidas.com adingo.jp adition.com aditude.cloud aditude.io " +
    "adjoe.zone adjust.com adkernel.com adlightning.com admanmedia.com admaster.cc admatic.de " +
    "admin.ch administracionelectronica.gob.es admixer.net adnxs-simple.com adnxs.com adnxs.net " +
    "adobe.com adobe.io adobe.net adobedc.net adobedtm.com adobelogin.com adobess.com adobestats.io " +
    "adotmob.com adp.com adriver.ru adroll.com adrta.com ads-twitter.com adsafeprotected.com " +
    "adsbynimbus.com adscale.de adsco.re adsmoloco.com adspend.space adspower.net adsrvr.org " +
    "adsurge.com adswizz.com adtarget.com.tr adtelligent.com adthrive.com adtng.com " +
    "adtrafficquality.google adx.ws adyen.com adzerk.net aepd.es aeroflot.ru aetna.com af.mil " +
    "afafb.com affirm.com afilias-nst.info afip.gob.ar afraid.org afribaba.com afrinic.net " +
    "afternic.com aftonbladet.se agkn.com agoda.com agora.io ahacdn.me ahajournals.org ahcdn.com " +
    "ahrefs.com aibixby.com aibotplatform.com aif.ru aihelp.net ailawandorder.com airasia.com " +
    "airbnb.com airbnb.net airtable.com airwallex.com aiv-cdn.net aiv-delivery.net ak-is2.net " +
    "aka-ns.net aka.ms akadns.net akadns99.net akahost.net akam.net akamai.com akamai.net " +
    "akamaiedge.net akamaihd.net akamaitech.net akamaitechnologies.com akamaixbc.net akamaized.net " +
    "akaquill.net akasripcn.net akismet.com akstat.io al-adtech.com alamy.com alarabiya.net " +
    "alchemer.com alchemy.com alfabank.ru algolia.net aliapp.org alibaba.com alibabacorp.com " +
    "alibabadns.com alicdn.com alidns.com aliexpress-media.com aliexpress.com aliexpress.ru " +
    "aliexpress.us alikunlun.com alikunlun.net alipay.com alipaydns.com alipayobjects.com aliyun.com " +
    "aliyuncs.com aliyuncsslb.com aliyuncsslbintl.com aljazeera.com aljazeera.net allaboutcookies.org " +
    "allawnos.com allawntech.com allegro.pl allnewyonoapps.com allocine.fr allrecipes.com " +
    "allstate.com alltrails.com alphapolis.co.jp alphonso.tv altervista.org ama-assn.org amagi.tv " +
    "amap.com amazon-adsystem.com amazon.ae amazon.ca amazon.co.jp amazon.co.uk amazon.co.za " +
    "amazon.com amazon.com.au amazon.com.br amazon.com.mx amazon.com.tr amazon.de amazon.dev " +
    "amazon.eg amazon.es amazon.fr amazon.ie amazon.in amazon.it amazon.nl amazon.pl amazon.sa " +
    "amazon.se amazonalexa.com amazonaws.com amazonaws.com.cn amazonsilk.com amazontrust.com " +
    "amazonvideo.com amd.com ameba.jp ameblo.jp ameli.fr amemv.com americanexpress.com amnesty.org " +
    "amocrm.ru amp-endpoint1.com amp-endpoint2.com amp-endpoint3.com amplience.net amplify.com " +
    "amplifyapp.com amplitude.com ampproject.org amspbs.com amx1.net amxrtb.com amzn.to an1.com " +
    "ancestry.com anchor.fm android.com angelfire.com animanch.com aniview.com anker-in.com " +
    "annunci69.it ansa.it anses.gob.ar antarvasna3.com anthropic.com anu.edu.au anwap.media " +
    "anybunny.org anydesk.com anyrtb.com aol.com ap.org ap4r.com apa.org apache.org apachefriends.org " +
    "apachelounge.com aparat.com apartments.com apdcdn.com api.aws apiblink.ru apigee.net apkpure.com " +
    "apkpure.net apkvision.org apnews.com apnic.net app-ads-services.com " +
    "app-analytics-services-att.com app-analytics-services.com app-measurement.com app.google " +
    "app.link appboy.com appcenter.ms appdome.com appfolio.com appier.net apple-cloudkit.com " +
    "apple-dns.cn apple-dns.net apple.com apple.news applovin.com applvn.com appsflyer.com " +
    "appsflyersdk.com appspot.com apptentive.com apptracer.ru aps.org arabtnt.com arabx.cam " +
    "arabxn.sex arbeitsagentur.de arc-msedge.net arca.live arcgis.com archdaily.com archive.is " +
    "archive.org archive.ph archiveofourown.org archives.gov archlinux.org arcticwolf.net " +
    "ardmediathek.de arduino.cc argos.co.uk argotunnel.com arionplay.com arizona.edu arlo.com " +
    "arm-msedge.net armgs.team army.mil arstechnica.com arte.tv artstation.com aruba.it " +
    "arubanetworks.com arxiv.org as.com asahi-net.or.jp asahi.com asana.com asos.com " +
    "assetsconfigcdn.org astrumu.io asu.edu asurascans.com asus.com asuscomm.com atera.com " +
    "aternos.org atl-paas.net atlassian.com atlassian.net atom.com atomile.com att.com att.net " +
    "attn.tv au.com auappservice.com audible.com audiomack.com auth0.com auth0app.com auth0edge.com " +
    "autodesk.com automattic.com autoplius.lt auvik.com av19t.com av380.net avast.com avcdn.net " +
    "avg.com aviasales.com avira.com avito.ru avito.st avsee.is avsxappcaptiveportal.com awin1.com " +
    "awmdm.com aws-prd.net aws-thinq-prd.net aws.com aws.dev awsdns-00.com awsdns-01.com " +
    "awsdns-02.com awsdns-03.com awsdns-04.com awsdns-05.com awsdns-06.com awsdns-07.com " +
    "awsdns-08.com awsdns-09.com awsdns-10.com awsdns-11.com awsdns-12.com awsdns-13.com " +
    "awsdns-14.com awsdns-15.com awsdns-16.com awsdns-17.com awsdns-18.com awsdns-19.com " +
    "awsdns-20.com awsdns-21.com awsdns-22.com awsdns-23.com awsdns-24.com awsdns-25.com " +
    "awsdns-26.com awsdns-27.com awsdns-28.com awsdns-29.com awsdns-30.com awsdns-31.com " +
    "awsdns-32.com awsdns-33.com awsdns-34.com awsdns-35.com awsdns-36.com awsdns-37.com " +
    "awsdns-38.com awsdns-39.com awsdns-40.com awsdns-41.com awsdns-42.com awsdns-43.com " +
    "awsdns-44.com awsdns-45.com awsdns-46.com awsdns-47.com awsdns-48.com awsdns-49.com " +
    "awsdns-50.com awsdns-51.com awsdns-52.com awsdns-53.com awsdns-54.com awsdns-55.com " +
    "awsdns-56.com awsdns-57.com awsdns-58.com awsdns-59.com awsdns-60.com awsdns-61.com " +
    "awsdns-62.com awsdns-63.com awsglobalaccelerator.com awstrack.me awswaf.com ax-dc-msedge.net " +
    "ax-msedge.net axios.com axis.com axon.ai ay.delivery ay267.com ayhal.com az24.vn aznude.com " +
    "azure-api.net azure-devices.net azure-dns.com azure-dns.info azure-dns.net azure-dns.org " +
    "azure.com azure.net azure.us azurecontainerapps.io azureedge.net azureedge.us azurefd.net " +
    "azurewebsites.net b-cdn.net b-msedge.net b2clogin.com bac.com backblaze.com backblazeb2.com " +
    "badoo.com bahn.de baidu.com baifentan.com bakusai.com bale.ai bamgrid.com bancodevenezuela.com " +
    "bandcamp.com bangcdn.net banki.ru bankofamerica.com barnesandnoble.com barracuda.com " +
    "barracudanetworks.com barrons.com battle.net bayern.de bazaarvoice.com bazos.sk bb.com.br " +
    "bbb.org bbc.co.uk bbc.com bbcgoodfood.com bbci.co.uk bblaa.com bcebos.com bcelive.com bcg.com " +
    "bcvcdn.com bdtelemetry.amazon bdurl.net bdydns.com beboo.ru bedrock.tech beeg.com beeg.porn " +
    "beeline.ru beget.com beget.ru behance.net beian.gov.cn belgium.be belkin.com bell-labs.com " +
    "benzinga.com bere.al berkeley.edu berlin.de bestbuy.com besthindiporn.com bet365.com " +
    "betano.bet.ar betano.pe betika.com betking.com betpawa.cm betpawa.co.tz betpawa.com betpawa.ug " +
    "betterstackdata.com betway.co.bw betway.co.za betweendigital.com beyla.site beyondtrustcloud.com " +
    "beyondwickedmapping.org bfmio.com bfmtv.com bfvideo.site bgdns.net bhojpurisex.site bible.com " +
    "biblegateway.com bidease.com bidmachine.io bidr.io bids.ws bidswitch.net bidvol.com " +
    "bigcartel.com bigcommerce.com biglobe.ne.jp bigo.sg bigolive.tv bihar.gov.in bikewale.com " +
    "bild.de bilibili.com bilibili.tv bilivideo.com billboard.com binance.com bing-pe.com bing.com " +
    "bing.net bingapis.com bingoblitz.com bingoplus.com biomedcentral.com biorxiv.org bit.ly " +
    "bitbucket.org bitdefender.com bitdefender.net bitdrift.io bitget.com bitly.com bitnami.com " +
    "bitrix24.com bitrix24.ru bitrixphone.com bitwarden.com bixbyllm.com bizjournals.com " +
    "bk6bba-resources.ru bkcdn.net bkn.go.id bkpay888.com blackberry.com blackberry.net " +
    "blackboard.com blackspider.com blacktoon423.com blacktoon424.com blacktoon425.com " +
    "bleepingcomputer.com blender.org blinkit.com blismedia.com blizzard.com blog.google blogger.com " +
    "blogspot.co.uk blogspot.com blogspot.de blooket.com bloomberg.com bls.gov blueapron.com " +
    "blueconic.net bluehost.com blxrbdn.com bmj.com bmw-motorrad.com.cn bnf.fr boardgamegeek.com " +
    "bodis.com boe.es boeing.com bol.com booking.com bookmark.xxx bookmyshow.com boomplaymusic.com " +
    "bootstrapcdn.com boredpanda.com bose.io boston.com bostonglobe.com bounceexchange.com " +
    "boutell.com box.com boyfriendtv.com boyuanhulian.com bpcl.in bpcyber.com bpexch.io bpexch.live " +
    "bpexch.org bpexch.xyz bplslb.com br.de bradesco.com.br braintree-api.com branch.io " +
    "brandbucket.com brandmetrics.com brave.com braze.com braze.eu brdtnet.com brevo.com " +
    "brightcloud.com brightcove.com brightcove.net brightspace.com brinkpos.net britannica.com " +
    "britishairways.com britishcouncil.org brivo.com broadcom.com brookings.edu brother.com brown.edu " +
    "browser-intake-datadoghq.com browser-intake-datadoghq.eu browser-intake-us5-datadoghq.com " +
    "browserleaks.org browsiprod.com bsclink.cn bsgslb.cn bsgslb.com bsky.app bsky.network " +
    "bstatic.com bt.co bt.com bt.dk btloader.com bttrack.com bu.edu budgetair.com buffer.com " +
    "bugsnag.com bumble.com bumlam.com bund.de bunny.net bunnyinfra.net business-standard.com " +
    "business.site businessinsider.com businesswire.com buydomains.com buymeacoffee.com buzzfeed.com " +
    "buzzoola.com buzzsprout.com bvfcdn.com bx-msedge.net bxcdn.net bybanking.com bybit.com " +
    "bynder.com byte008.com bytedance.com bytedns1.com bytedns3.com byteeffecttos-g.com " +
    "bytefcdn-oversea.com bytefcdn-ttpeu.com bytefcdn-ttpus.com bytefcdn.com bytegecko.com " +
    "byteglb.com bytegle.tech bytegslb.com byteimg.com bytelb.net byteoversea.com byteoversea.net " +
    "byteplusvod.com byu.edu c-srv.de c6gj-static.net ca.gov cachefly.net cadenaser.com cadent.com " +
    "cafe24.com cafebazaar.ir caixa.gov.br calameo.com calculator.net calendly.com caliente.mx " +
    "callrail.com caltech.edu cam.ac.uk cambridge.org canada.ca cancer.gov cancer.org caniuse.com " +
    "canonical.com canva.com canva.site canvas-user-content.com capcut.com capcutapi.com capcutapi.us " +
    "capitalone.com capitalonegslbex.com capitaloneshopping.com captcha-delivery.com cardekho.com " +
    "cardgames.io cardmarket.com carfax.com carnet.hr carrd.co carsensor.net casalemedia.com " +
    "case-battle.moe case-battle.tax casinoplus.com.ph casio.com catonetworks.com cbc.ca cbr.ru " +
    "cbs.com cbsivideo.com cbsnews.com cbssports.com cc-ecdn.net ccc.de ccgateway.net cctv.com " +
    "cdc.gov cdek.ru cdiscount.com cdn-apple.com cdn-cookieyes.com cdn-vk.ru cdn20.com cdn77.icu " +
    "cdn77.org cdnbuild.net cdngslb.com cdnhwc1.com cdnhwc2.com cdnhwc3.com cdnhwcuim119.com " +
    "cdnhwczba04.com cdninstagram.com cdnvideo.ru cell.com celtra.com census.gov census.gov.in " +
    "centertel.pl centinel-analytica.com centos.org centralnic.net centrastage.net centurygame.com " +
    "cern.ch certum.pl change.org channel4.com channelnewsasia.com chapturist.com character.ai " +
    "chartbeat.com chartbeat.net chartboost.com charter.net chase.com chatgpt.com chatgpt.site " +
    "chaturbate.com check24.de checkpoint.com chess.com chewy.com chicagotribune.com china.com.cn " +
    "chinadaily.com.cn chinamobile.com chinanews.com.cn chinaz.com chip.de choiceadvantage.com " +
    "chordtela.com chosun.com chrome.com chromium.org chron.com churchofjesuschrist.org churnzero.net " +
    "cia.gov cian.ru cib.com.cn cisa.gov cisco.com ciscospark.com citex.info citi.com citrix.com " +
    "cityheaven.net ck-ie.com clarin.com clarity.ms clarium.io classdojo.com classlink.com claude.ai " +
    "claude.com claudeusercontent.com clean.gg clemson.edu clerk.com clevelandclinic.org clever.com " +
    "clevertap-prod.com clickagy.com clickup.com clients-cdnnow.ru clinch.co clinicaltrials.gov " +
    "clmbtech.com cloud.com cloud.microsoft cloud.sap cloudapp.net cloudappsecurity.com " +
    "cloudflare-dns.com cloudflare.com cloudflare.net cloudflareclient.com cloudflareinsights.com " +
    "cloudflarestatus.com cloudflarestorage.com cloudfront.net cloudfunctions.net cloudhub.io " +
    "cloudinary.com cloudlinks.cn cloudns.net cloudsink.net cloudx.io cmediahub.ru cmoa.jp cms.gov " +
    "cmu.edu cnbc.com cnblogs.com cnet.com cnil.fr cnki.net cnn.com cnnbrasil.com.br cnr.it cnrs.fr " +
    "cnstrc.com co.com coca-cola.com code.org code42.com codeberg.org codebig2.net codepen.io coe.int " +
    "coinbase.com coindesk.com coingecko.com coinmarketcap.com collegeboard.org collider.com " +
    "colliderporn.com colorado.edu colorlib.com coloros.com colostate.edu columbia.edu com.be com.com " +
    "comcast.com comcast.net comix.to comodo.com comodoca.com company-target.com complianz.io " +
    "computerworld.com conectate.com.do confiant-integrations.net congress.gov connatix.com " +
    "connect.aws connectad.io connman.net consentmanager.net constantcontact.com constellix.com " +
    "consultant.ru consumerreports.org contentsquare.com contentsquare.net contextweb.com " +
    "controlup.com conviva.com cookiebot.com cookiedatabase.org cookielaw.org cookieyes.com " +
    "cookpad.com cootlogix.com copper6.com copyright.gov core.microsoft cornell.edu correios.com.br " +
    "correoargentino.com.ar corriere.it cosmopolitan.com costco.com coupang.com coupangcdn.com " +
    "coursera.org cox.net coxautoinc.com cpan.org cpanel.com cpanel.net cpi.ad.jp cpmstar.com " +
    "cquotient.com craigslist.org crashlytics.com crazyegg.com crazygames.com crazymaplestudios.com " +
    "crcdn.pro crealitycloud.com creativecdn.com creativecommons.org creditkarma.com cribl.cloud " +
    "cricbuzz.com cricinfo.com criteo.com criteo.net crm.dev crn77.com croc.ru crossthegame.com " +
    "crowdstrike.com croxyproxy.com crpt.ru crunchbase.com crunchyroll.com crwdcntrl.net crypto.com " +
    "csdn.net cspserver.net ct.gov ctadns.cn ctdns.cn ctecdn.cn ctfassets.net ctlcdn.cn ctmail.com " +
    "ctnsnet.com ctrip.com ctripgslb.net ctvnews.ca cuny.edu curl.se curseforge.com cursor.com " +
    "cursor.sh cursorvm.com custhelp.com customer.io cutt.ly cve.org cvent.com cvs.com cwi.nl " +
    "cxense.com cyberark.com cygwin.com cymru.com czbooks.net d-net.pro dafont.com dagbladet.no " +
    "dailyinnovation.biz dailymail.co.uk dailymail.com dailymotion.com dalyfeds.com darkero.com " +
    "dashnxdomain.net databricks.com datadoghq-browser-agent.com datadoghq.com datadome.co " +
    "dataprivacyframework.gov datto.com daum.net dazn.com db.com dbankcdn.com dbankcloud.cn " +
    "dbankcloud.com dbankcloud.ru dbankedge.cn dc-telemetry.net dcinside.com ddns.net ddnss.de de.com " +
    "deadline.com debian.org deepintent.com deepl-cdn.com deepl.com deepseek.com deere.co deere.com " +
    "deezer.com defense.gov degruyterbrill.com delish.com delivrfy.cloud dell.com deloitte.com " +
    "delta.com deltaork.com demandbase.com demandware.net demdex.net depop.com derstandard.at " +
    "desitales2.com desitelugusex.com detik.com dev.to deviantart.com devicetask.com devil69porn.tv " +
    "devvit.net dhgate.com dhl.com dhl.de dhs.gov dickssportinggoods.com dictionary.com " +
    "didiglobal.com digg.com digicert.cn digicert.com digicertdns.com digikala.com digital.com " +
    "digitallocker.gov.in digitalocean.com digitaloceanspaces.com digitaltrends.com dinahosting.com " +
    "dion.ne.jp directnic.com diretta.it discogs.com discomax.com discord.com discord.gg " +
    "discord.media discordapp.com discordapp.net discovery.com dish.com disney.com disneyplus.com " +
    "disqus.com distmed.com divar.ir dji.com dlsite.com dmca.com dmcdn.net dmm.co.jp dmm.com dmoz.org " +
    "dmxleo.com dns-finder.com dns-parking.com dns-shop.ru dns.br dns.cn dns.com dns.google dns.jp " +
    "dnse0.com dnse1.com dnse2.com dnse3.com dnse4.com dnse5.com dnsimple.com dnsip.com " +
    "dnsmadeeasy.com dnsmeasurement.com dnsowl.com dnspod.com dnspod.net dnsswitch.net dnsv.jp " +
    "dnsv1.com.cn dnsv2.com dnsv4.com dnsv5.com docker.com docker.io docomo.ne.jp doctolib.fr " +
    "docusign.com docusign.net dogdrip.net doh.pub doi.org dol.gov domain.com domaincontrol.com " +
    "domaindetails.com domaintools.com domedns.net dominos.com dondominio.com donga.com donmai.us " +
    "doofinder.com doordash.com doppiocdn.com doppiocdn.media dord.gov.in dot.gov dotaplabs.net " +
    "dotomi.com douban.com doubao.com doubleclick.net doubleverify.com douyin.com douyincdn.com " +
    "douyinliving.com douyinpic.com douyinvod.com downloadpage.xyz doxygen.org dpboss.tax dpbossb.net " +
    "dpbossnet.me dpbosssattamatka.com dpbossss.com dpbossss.net dpbossx.net dr.dk draftkings.com " +
    "dramaboxdb.com dreame.tech dreamhost.com dreamstime.com dribbble.com drmgms.com drom.ru " +
    "dropbox-dns.com dropbox.com dropboxapi.com dropboxusercontent.com dropcatch.com drpc.org " +
    "drupal.org drweb.com dssedge.com dssott.com dstat.li dtignite.com dto.jp dtscout.com dtvce.com " +
    "dual-s-dc-msedge.net dual-s-msedge.net duckdns.org duckduckgo.com duke.edu duolingo.com " +
    "duosecurity.com dv.tech dvr163.com dw.com dyingbirds.com dyn.com dynadot.com dynamics.com " +
    "dynamicyield.com dynatrace.com dyndns.org dyndns.tv dyz9.top dzen.ru dzexams.com e-hentai.org " +
    "e-msedge.net e-recht24.de e2ro.com e621.net ea.com earnin.com earthlink.net easebar.com " +
    "eastmoney.com easy4ipcloud.com easybell.de easybrain.com easydns.com easyjet.com easytrader.ir " +
    "ebay.ca ebay.co.uk ebay.com ebay.com.au ebay.de ebay.it ebaycdn.net ebayimg.com ebaystatic.com " +
    "ebsco.com ec-lyon.fr ecdnx.com ecfr.gov echosat.net echostarcdn.com eclipse.org ecnavi.jp " +
    "ecombdapi.com economictimes.com economist.com ecosia.org ecwid.com ed.ac.uk ed.gov edgcdn.net " +
    "edge.apple edge2befaster.net edgecastdns.net edgecdn.ru edgedns-tm.info edgekey.net " +
    "edgesuite.net edna.ru edu-servers.net education.ne.jp edx.org eenadu.net eepurl.com eeroup.com " +
    "eeroupdate.com eff.org egnyte.com eia.gov eitaa.com ekstrabladet.dk elastic-cloud.com elastic.co " +
    "elasticbeanstalk.com elconfidencial.com elcorteingles.es eldiario.es eleconomista.es " +
    "elegantthemes.com elementor.com elespanol.com elevenlabs.io elle.com elmundo.es elpais.com " +
    "elperiodico.com elsevier.com elster.de eltiempo.es emag.ro emaktab.uz emarsys.net emb-api.com " +
    "emojipedia.org enable-javascript.com enacdn.net enerbank.com energy.gov engadget.com " +
    "enlaces.edu.sv enlightenment.org entrepreneur.com entrust.net envato.com envato.market epa.gov " +
    "epam.com epfindia.gov.in epfl.ch epicgames.com epicgames.dev eporner.com eqtv.io erome.com " +
    "eroterest.net es.io esa.int escort.club eset.com eset.systems eskimi.com espn.com espncdn.com " +
    "esquire.com estadao.com.br ethz.ch etrade.com etsy.com eu-1-id5-sync.com eu.com eu.org " +
    "eufylife.com eum-appdynamics.com eurekalert.org eurodns.com euronews.com europa.eu " +
    "europapress.es eventbrite.co.uk eventbrite.com eventim.de everesttech.net evergage.com " +
    "evernote.com evo-games.com ew.com ewaybillgst.gov.in ex.co exacttarget.com " +
    "examinationservices.nic.in example.com example.org excite.co.jp exelator.com exhentai.org " +
    "exp-tas.com expedia.com expireddomains.com expo.dev express.co.uk expressapisv2.net expressen.se " +
    "expressvpn.com ey.com eye4.cn eyeota.net ezoic.net ezviz7.com ezvizlife.com ezvizru.com " +
    "f-sos.net f5.com f66bb40e63ff29fa38e44455664927a3.com f95zone.to faa.gov fabguys.com " +
    "fabswingers.com facebook.com facebook.net faceit.com facemojikeyboard.com familysearch.org " +
    "fandom.com fanduel.com fanfiction.net fang.com fao.org fapello.com faphouse.com faphouse2.com " +
    "faqs.org farfetch.com farlightgames.com fast.com fastclick.net fastcompany.com fastdl.app " +
    "fastecn.com fastly-edge.com fastly-masque.net fastly.net fastlydns.net fastlylb.net " +
    "fatalmodel.com fawanews.sc faz.net fazenda.gov.br fb.com fb.me fb.watch fbcdn.net fbi.gov " +
    "fbpigeon.com fbsbx.com fc2.com fcc.gov fda.gov fdown.net featureassets.org federalregister.gov " +
    "federalreserve.gov fedex.com fedoraproject.org feedburner.com feedly.com feednews.com feishu.cn " +
    "fema.gov fetlife.com feverup.com fflivegame.com ficbook.net fidelity.com fifa.com figma.com " +
    "filecoster.com filesdl.top filezilla-project.org filmaffinity.com filmeri.com filmweb.pl " +
    "filmyfly.army filmyfly.broker filmyfly.care filmyfly.church filmyfly.direct filmyfly.family " +
    "filmyfly.fish filmyfly.gift filmyfly.haus filmyfly.kred filmyzilla74.com filmyzilla76.com " +
    "filmyzilla79.com finam.ru findagrave.com findlaw.com findmykids.org finn.no firebaseapp.com " +
    "firebaseio.com firefox-portal-detection.com firefox.com firetvcaptiveportal.com firstvds.ru " +
    "firwinds.site fitbit.com fivecdm.com fiverr.com flashscore.com flashscore.com.ng flashscore.fr " +
    "flashscore.mobi flashtalking.com flaticon.com flic.kr flickr.com flightaware.com " +
    "flightradar24.com flingo.tv flipboard.com fliphtml5.com flipkart.com flipsnack.com flixcdn.com " +
    "flowgpt.com flurry.com fmkorea.com fnac.com focus.de foggymorningmist.com fontawesome.com " +
    "foodnetwork.com fool.com football.com footprintdns.com forbes.com force.com ford.com forebet.com " +
    "foreignpolicy.com forms.gle formula1.com forogore.net forter.com forticloud.com fortinet.com " +
    "fortinet.net fortnite.com fortune.com fotmob.com found.io foursquare.com fox.com foxbusiness.com " +
    "foxnews.com foxsports.com fpjs.io fpo.xxx frameo.net framer.com france24.com franceinfo.fr " +
    "fraunhofer.de free.fr freebsd.org freedesktop.org freefiremobile.com freenet.de freepik.com " +
    "freeporno.xxx freepornvideo.sex freesexkahani.com freetype.org freilassing.ru freshchat.com " +
    "freshdesk.com freshworks.com frontiersin.org fsu.edu ft.com ftc.gov fti.net ftstatic.com " +
    "fu-berlin.de fubo.tv fujitsu.com fullstory.com funinexch.com funpay.com fuq.com furaffinity.net " +
    "futbin.com fwmrm.net fyber.com g.co g.page g2.com gaijin.net galaxy-cdn.com gallup.com " +
    "gameanalytics.com gameloft.com gamemania.co.ke gamepass.com gamespot.com gamestop.com " +
    "gamewith.jp gamma.app gandi-ns.fr gandi.net gannett-dns.com gaohuaassetmanagement.cn gap.com " +
    "garant.ru garanteprivacy.it garena.com garenanow.com garmin.com gartner.com gasipedibexide.com " +
    "gatech.edu gazzetta.it gboxlab.com gcash.com gccdn.cn gccdn.net gcd-dns.com gcdn.co " +
    "gdatasecurity.de gdemoideti.ru gdz-raketa.ru gdz.ru geeksforgeeks.org gemini.google gemius.pl " +
    "generatepress.com genius.com gentoo.org geobasket.ru geocities.com geocomply.com geoedge.be " +
    "geoipcheck.com georgetown.edu geotrust.com gesetze-im-internet.de getbootstrap.com getgo.com " +
    "getpocket.com gettyimages.com getui.com getyourguide.com ggpht.com ghcr.io ghost.org giex.ru " +
    "gifshow.com gigya.com gihc.net gimp.org giphy.com gismeteo.ru gist.build git-scm.com gitbook.io " +
    "gitea.com gitee.com github.blog github.com github.io githubassets.com githubcopilot.com " +
    "githubusercontent.com gitlab.com gitlab.io gizmodo.com glance-cdn.com glanceapis.com " +
    "glassdoor.com glbimg.com global-e.com globalcdn.co globalnews.ca globalsign.com " +
    "globenewswire.com globo.com glpals.com glulive.com gm.com gmail.com gmarket.co.kr gmx.net " +
    "gname-dns.com gnome.org gnu.org go-mpulse.net go-vip.net go.com go.dev goal.com goal7.co " +
    "godaddy.com goethe.de gofundme.com gog.com goguardian.com gohugo.io goldapple.ru goo.gl " +
    "goodhousekeeping.com goodreads.com goodreturns.in google-analytics.com google.at google.be " +
    "google.ca google.ch google.cl google.cn google.co.id google.co.il google.co.in google.co.jp " +
    "google.co.kr google.co.nz google.co.th google.co.uk google.co.ve google.co.za google.com " +
    "google.com.ar google.com.au google.com.bd google.com.br google.com.co google.com.do " +
    "google.com.hk google.com.jm google.com.mx google.com.my google.com.ng google.com.np " +
    "google.com.pe google.com.ph google.com.pk google.com.sa google.com.sg google.com.tr " +
    "google.com.tw google.com.ua google.com.vn google.cz google.de google.es google.fr google.gr " +
    "google.ie google.it google.nl google.pl google.ru google.se google.us googleadservices.com " +
    "googleapis.cn googleapis.com googleblog.com googledomains.com googlehosted.com googlesource.com " +
    "googlesyndication.com googletagmanager.com googletagservices.com googleusercontent.com " +
    "googlevideo.com googlezip.net googll.store goojara.to gorgias.chat gos-gsp.io goskope.com " +
    "gosuslugi.ru gotinder.com goto.com gotowebinar.com govinfo.gov gpcloudservice.com grafana.com " +
    "grafana.net grammarly.com grammarly.io grammarly.net granbluefantasy.jp grandviewresearch.com " +
    "granola.ai gravatar.com gree-apps.net gree-pf.net greenhouse.io greenpeace.org " +
    "greylabeldelivery.com grindr.com grok.com growcdnssedge.com growthbook.io groww.in gshifen.com " +
    "gsmarena.com gst.gov.in gstatic.com gtld-servers.net gtld.biz gtm-a2b2.com guard.io " +
    "guardian.co.uk guardingvision.com gulfnews.com gumgum.com gumroad.com gutenberg.org gva.es " +
    "gvt1-cn.com gvt1.com gvt2.com gvt3.com gwfb.net gwu.edu gzip.org gzone.ph h1clayd.click h264.io " +
    "haberler.com habr.com hackaday.com hadronid.net hai8g.com hamyar.me handelsblatt.com handle.net " +
    "hanime1.me happy-porn.com hardened-php.net harman.com harpersbazaar.com harvard.edu " +
    "harvardhealth.org hashicorp.com hatena.ne.jp hatenablog.com hath.network hawaii.edu haxx.se " +
    "hbo.com hbomax.com hbr.org hbs.edu hcaptcha.com hdhub4u.bi hdhub4u.cl hdhub4u.free hdslb.com " +
    "hdtube.porn he.net health.mil healthline.com heart.org heise.de hellotalk8.com helsinki.fi " +
    "hentai.name heovl.im hepsiburada.com here.com hereapi.com herokuapp.com herokudns.com hessen.de " +
    "hetzner.com heylink.me heytapdl.com heytapdownload.com heytapimg.com heytapmobi.com " +
    "heytapmobile.com heyzine.com hga027.com hh.ru hhs.gov hichina.com hicloud.com hicloudcam.com " +
    "higgsfield.ai hihonor.com hihonorcloud.com hik-connect.com hikops.com hilton.com " +
    "hindustantimes.com hinet.net hingeprod.net hisavana.com histats.com history.com hitomi.la " +
    "hiyaapi.com hln.be hltv.org hm.com hollywoodbets.net hollywoodreporter.com home-assistant.io " +
    "home.blog home.pl homedepot.com homes.com honeygain.com honeywell.com honor.com hookspf.com " +
    "hootsuite.com hopkinsmedicine.org hopnode.icu hostedemail.com hostedrmm.com hoster.kz hoster.ru " +
    "hosteurope.de hostgator.com hostgator.com.br hostinger.com hostingradio.ru hostpoint.ch " +
    "hotels.com hotjar.com hotjar.io hotmail.com hotmart.com hotpepper.jp hotstar.com hotxv.com " +
    "house.gov houseofshipping.pk houzz.com hover.com howstuffworks.com howtogeek.com hoyoverse.com " +
    "hp.com hpdaas.com hpe.com hpeprint.com hrw.org hrzn-nxt.com hs-analytics.net hs-banner.com " +
    "hs-scripts.com hscollectedforms.net hse.ru hsforms.com hstgr.net html-load.cc html-load.com " +
    "httpbin.org huawei.com hubapi.com hubspot.com hubspot.net hubspotusercontent-na1.net hudl.com " +
    "huffingtonpost.com huffpost.com hugedomains.com huggingface.co hulu.com humeysha.com " +
    "humoruniv.com huntress.io hurelax.com hurriyet.com.tr huya.com hwcdn.ru hyatt.com hybrid.ai " +
    "hyperliquid.xyz hyprmx.com hyundai.com i18n-pglstatp.com iana.org iastate.edu ibb.co ibm.com " +
    "ibosscloud.com ibytedtos.com ibyteimg.com icanhazip.com icann.org ice.com ici.fr " +
    "icloud-content.com icloud.com icloud.com.cn icndns.net ico.org.uk icpsuawn1zy5amys.com id.me " +
    "id5-sync.com id5-tech.io idealista.com idealista.it idealo.de identrust.com idnes.cz iea.org " +
    "ieee.org ietf.org ifconfig.co ifconfig.me ifeng.com ifood.com.br igamecj.com ign.com " +
    "igodigital.com ihc.ru iheart.com iheartmobo.com iherb.com ihg.com iiko.it iionads.com ijavhd.com " +
    "ikarem.io ikea.com ilfattoquotidiano.it illinois.edu illuminateed.com illusionblack.com " +
    "ilmessaggero.it ilmeteo.it ilo.org ilovepdf.com ilsole24ore.com iltalehti.fi ilya-melnikov.ru " +
    "im-apps.net imagefap.com imagemagick.org imageshack.com imageshack.us imcmdb.net imdb.com " +
    "imf.org imgix.net imgsmail.ru imgsrc.ru imgur.com immedia-semi.com immersivelabs.com " +
    "immersivelabs.online immobiliare.it immobilienscout24.de immunet.com imoim.net impact.com " +
    "impervadns.net imrworldwide.com in.gov in.net inbake.com inc.com incapdns.net incognia.com " +
    "ind.sex ind.xxx indazn.com indeed.com independent.co.uk index.hr index.hu indexww.com " +
    "indiamart.com indiana.edu indianexpress.com indianrail.gov.in indiansexstories3.com " +
    "indiatimes.com indiatoday.in indiegogo.com indoav.com indown.io inet.fi infobae.com infobip.com " +
    "infocyte.com infolinks.com infomaniak.ch infomaniak.com infoseek.co.jp infoweb.ne.jp infura.io " +
    "ingage.tech inkuai.com inleed.net inmobi.com inmobicdn.net inmotionhosting.com inner-active.mobi " +
    "innovid.com inps.it insightexpressai.com instabug.com instacart.com instagram.com " +
    "instamatch99.com instructables.com instructure.com int08h.com intel.com intelbras.com.br " +
    "intentiq.com intercom.com intercom.io intercomcdn.com interfax.ru intergient.com interia.pl " +
    "intuit.com inven.co.kr investing.com investopedia.com invisalign.com invisioncic.com inxxx.com " +
    "ioam.de iol.co.za ionos.de iop.org ioref.io ioriveredge.net iotbing.com iotcplatform.com " +
    "ip-api.com ip.sb ipapi.co ipcc.ch ipify.org ipinfo.io iponweb.net iporntv.net ipredictive.com " +
    "ipv4only.arpa ipwho.is iq.com iqiyi.com iqm.com irctc.co.in irishtimes.com irs.gov is.gd " +
    "isaidub.green isappcloud.com isc.org iscorp.com island.io islonline.net isnssdk.com iso.ch " +
    "iso.org ispconfig.org ispot.tv issuu.com istockphoto.com it.com itau.com.br itch.io iterable.com " +
    "itmedia.co.jp itsupport247.net itu.int itv.com iu.edu iubenda.com ivi.ru ixbt.com ixigua.com " +
    "ixl.com ixxx.com izy0.com jable.tv jagex.com jagex.network jagran.com jal.co.jp jalan.net " +
    "jamanetwork.com jamb.gov.ng jamfcloud.com jampp.com janitorai.com japanpost.jp japantimes.co.jp " +
    "java.com javsub.blog javwow.com jc-gs.com jcpenney.com jd.com jetbrains.com jftechws.com jhu.edu " +
    "jimdo.com jimdofree.com jimdosite.com jino.ru jio.com jivox.com jma.go.jp jobstreet.com " +
    "johndeerecloud.com johnlewis.com joinmassive.com jomodns.com joom.com joomla.org jotform.com " +
    "joyclub.de joyn.de joytraffic.net jpost.com jpush.cn jquery.com jra.go.jp jra.jp js.org " +
    "jsdelivr.net jst.go.jp jstor.org jtvnw.net judge.me juegosonce.es julydns.com jumpcloud.com " +
    "juneworewyjyna.com juntadeandalucia.es juris.de jusbrasil.com.br just-eat.co.uk justdial.com " +
    "justia.com justice.gov justwatch.com jutarnji.hr jw.org jwplayer.com jwpltx.com jwplyr.com " +
    "kaggle.com kahoot.it kaiserpermanente.org kakaku.com kakao.com kakaocdn.net kakuyomu.jp " +
    "kaltura.com kamareels2.com kandji.io kargo.com karnataka.gov.in kaspersky-labs.com kaspersky.com " +
    "kaspi.kz kasserver.com kbz0pwvxmv.com kde.org kdocs.cn keenetic.io kefir.games keirin.jp " +
    "kemenag.go.id kemensos.go.id kemkes.go.id kernel.org ketchcdn.com kgslb.com khabar.bet " +
    "khanacademy.org kia.com kick.com kicker.de kickstarter.com kidoz.net kingbokep.tv " +
    "kinghost.com.br kingsgroupgames.com kinnser.net kinopoisk.ru kinsta.cloud kir2kos.net kit.com " +
    "kit.edu klarna.com klarna.net klaviyo.com kleinanzeigen.de knowbe4.com ko-fi.com kobo.com " +
    "kochava.com kohls.com kolkataff.tv kommersant.ru komoot.com kompas.com konami.net kontur.ru " +
    "kooora.com koselarab.com kp.ru kpmg.com kraken.com kremlin.ru krillion.io krone.at " +
    "krushmedia.com ks-cdn.com ksapisrv.com kslawin.com ksord.com ksyna.net ksyuncdn.com kuaishou.com " +
    "kubernetes.io kueezrtb.com kugou.com kunluncan.com kunlungr.com kunlunsl.com kustomerapp.com " +
    "kw.com kwai-pro.com kwai.com kwai.net kwaipros.com kwcdn.com kwimgs.com kxcdn.com l.ink " +
    "ladepeche.fr ladies.de ladsp.com lanacion.com.ar laposte.fr laracasts.com laravel.com larazon.es " +
    "last.fm lastampa.it lastpass.com latamairlines.com latimes.com launchdarkly.com launchpad.net " +
    "lausd.net lavanguardia.com lazada.co.id lazada.com.ph lazada.sg lazybumblebee.com " +
    "leadconnectorhq.com leagueoflegends.com leakgallery.com learnings.ai leboncoin.fr " +
    "lector-mangas.lat lecturas.com leetcode.com lefigaro.fr legacy.com legislation.gov.uk lego.com " +
    "leiniao.com lel.asia lemonde.fr lencr.org lenovo.com lenovo.com.cn lenovomm.com lenta.com " +
    "lenta.ru leparisien.fr lequipe.fr leroymerlin.es leroymerlin.fr letras.mus.br letsencrypt.org " +
    "letsmessagenow.com letsporn.com letterboxd.com lfstrm.tv lg.com lge.com lgsmartad.com " +
    "lgthinq.com lgtvcommon.com lgtviot.com lgtvsdp.com liadm.com libbyshelf.com liberation.fr " +
    "libero.it liberty-nodes.online libp2p.direct libpng.org libreoffice.org librus.pl libsyn.com " +
    "licdn.com lichess.org life360.com lifehacker.com liftoff-creatives.io liftoff.io lijit.com " +
    "like.video likeevideo.ru lilly.com lin.ee line-apps.com line-scdn.net line.me linenshorts.ru " +
    "linkedin.com linkmake.in linksynergy.com linktr.ee linode.com list-manage.com listcrawler.eu " +
    "listdl.com liteapks.com litix.io litnet.com litres.ru live-video.net live.com live.net " +
    "livechatinc.com livedns.co.uk livedoor.jp livehindustan.com liveintent.com liveinternet.ru " +
    "livejournal.com livekit.cloud livemint.com liverpool.com.mx livescience.com livescore.com " +
    "livescore.cz lk21official.cc llamarpc.com ln-msedge.net lnk.to lnkd.in loc.gov localytics.com " +
    "locaweb.com.br loggly.com login.gov logitech.com logitech.io lokalise.com lonelyplanet.com " +
    "loobygamesonline.com lookmovie2.to loom.com loopia.se loopme.me loteriadehoy.com lovable.app " +
    "lovable.dev loveholidays.com lowes.com loxonecloud.com lse.ac.uk lsrelayaccess.com " +
    "ltwebstatic.com lua.org lululemon.com luma.com luticlip.com luugy.com luxuretv.com lwsdns.com " +
    "lww.com lync.com m.me m1vm.com mac.com macromedia.com macrumors.com macys.com made-in-china.com " +
    "madrasati.sa magazineluiza.com.br magnific.com magnite.com magonet.ru maharashtra.gov.in " +
    "mail.com mail.ru mailchi.mp mailchimp.com mailerlite.com mailin.fr mainichi.jp makemytrip.com " +
    "makerworld.com malwarebytes.com mam.dev man7.org managed-vps.net manchester.ac.uk mangabuff.ru " +
    "mangago.me mangosip.ru manhwaweb.com manulife-sinochem.com manutouch.com.cn mapbox.com " +
    "mapquest.com marca.com mariadb.org maricopa.gov marinetraffic.com marketingcloudapis.com " +
    "marketwatch.com markmonitor.com marksandspencer.com markt.de marktplaats.nl marphezis.com " +
    "marriott.com marzaent.com mashable.com mastercard.com mastodon.social match.com mathtag.com " +
    "mathworks.com maticooads.com matomo.cloud matomo.org matterport.com max.com max.ru maxesads.com " +
    "maynoe.com mayoclinic.org mbga.jp mcafee.com mcafee.net mcdonalds.com mcgill.ca mckinsey.com " +
    "mcusercontent.com mdpi.com mdr.de me.com meb.gov.tr mechacomic.jp medal.tv medallia.com " +
    "medallia.eu media-amazon.com media.net mediaexpert.pl mediafire.com mediago.io " +
    "mediagotechnology.com mediatek.com mediation.goog mediavine.com mediawiki.org " +
    "medicalnewstoday.com medicare.gov medium.com medlineplus.gov medscape.com medu.ir meesho.com " +
    "meetcircle-netgear.co meethue.com meetup.com mega.co.nz mega.nz megafon.ru meitu.com meituan.com " +
    "meituan.net memcached.org menlosecurity.com meraki.com mercadolibre.com mercadolibre.com.ar " +
    "mercadolibre.com.mx mercadolivre.com.br mercadopago.com mercadopago.com.br mercari.com " +
    "mercedes-benz.com merchant-center-analytics.goog merkle.io merlincdn.net merriam-webster.com " +
    "meslibertines.com messenger.com meta.ai meta.com metaaivm.com metamask.io meteoblue.com " +
    "meteored.com.ar metmuseum.org metro.co.uk mfadsrvr.com mgid.com mgslb.com mgts.ru " +
    "mheducation.com mhlw.go.jp mhverifier.ru mi-img.com mi.com michaels.com michelin.com micpn.com " +
    "microsoft.com microsoft.us microsoftapp.net microsoftazuread-sso.com microsoftonline.com " +
    "microsoftpersonalcontent.com midjourney.com mihanwebhost.com miibeian.gov.cn miit.gov.cn " +
    "miitbeian.gov.cn mikrotik.com mileroticos.com milfporn.tv mimecast.com mindbox.ru " +
    "minecraft-services.net minecraft.net minhngoc.net.vn miniclippt.com mintegral.com mintegral.net " +
    "minutemedia-prebid.com mioffice.cn miraheze.org miro.com mirror.co.uk mirtesen.ru missav.ai " +
    "missav.live missav.ws missav123.com missena.io mit.edu mitre.org miui.com miwifi.com " +
    "mixcloud.com mixpanel.com mk.ru mktoresp.com ml314.com mlb.com mlstatic.com mmcdn.com " +
    "mmechocaptiveportal.com mmstat.com mncdn.com mo.gov mobcup.fm mobile.de mobiledokan.com " +
    "mobilefuse.com mobileiron.com mobilexh.live mobilityware.com mobiuspace.net mobolize.com " +
    "modrinth.com modsecurity.org moe.gov.om moe.video moengage.com mogujie.com mojang.com " +
    "mojohost.com moloco.com momon-ga.com momoshop.com.tw monash.edu monday.com moneycontrol.com " +
    "mongodb.com mongodb.net moodle.com moodle.org mookie1.com mooo.com morningstar.com mos.ru " +
    "mosspf.com mosspf.net mossturbo.com mosyle.com mountain.com movetv.com moviesda.ski " +
    "moviesda36.com moviezda.co moviezda.me moviezda.net moviezwap.codes moz.com mozgcp.net " +
    "mozilla.com mozilla.net mozilla.org mp.gov.in mp4moviez.art mparticle.com mpg.de mps.gov.cn " +
    "mradx.net mrf.io ms.now msappproxy.net msauth.net msdn.com msecnd.net msedge.net msftauth.net " +
    "msftauthimages.net msftconnecttest.com msftncsi.com msftstatic.com msi.com msidentity.com " +
    "msn.com msu.edu msu.ru mtgglobals.com mts.ru mundodeportivo.com muni.cz muse.ai museagent.com " +
    "musicdel.ir mux.com mwbsys.com mwscdn.ru mxptint.net my.com my.gov.ir my3w.com myanimelist.net " +
    "mybluehost.me mycdn.me mydramawave.com myfritz.net myftpupload.com mygaru.com myhuaweicloud.com " +
    "myinstants.com mynavi.jp mynetname.net myntra.com mypurecloud.com myq-cloud.com myqcloud.com " +
    "myqnapcloud.com myreadingmanga.info mysecurecloudhost.com myshopify.com myspace.com mysql.com " +
    "mysterium.network mystrikingly.com mythad.com myvzw.com myworkday.com myworkdayjobs.com " +
    "myxh.blog mzstatic.com n-able.com n-tv.de n8n.io nabu.casa name-services.com name.com " +
    "namebrightdns.com namecheap.com namecheaphosting.com namepros.com namu.wiki nanit.com narod.ru " +
    "narvar.com nasa.gov nasdaq.com nate.com nationalacademies.org nationalarchives.gov.uk " +
    "nationalgeographic.com nato.int nature.com naukri.com naver.com navitime.co.jp navy.mil nazwa.pl " +
    "nba.com nbc.com nbcnews.com nbcsports.com nbcuni.com nbcuott.com nber.org ncsu.edu nd.edu " +
    "ndash.net ndcpp-os.com ndcpp.com ndmdhs.com ndr.de ndtv.com nease.net nejm.org nel.goog " +
    "nelreports.net neon.tech nesine.com nespresso.com nessus.org nest.com netangels.ru netbird.io " +
    "netcraze.io netease.com netflix.com netflix.net netgate.com netgear.com netis.cc netkeiba.com " +
    "netlify.app netlify.com netscalergateway.net netscape.com netsuite.com network-auth.com " +
    "network-lc.ru networkadvertising.org newegg.com newgrounds.com newrelic.com news.cn news.com.au " +
    "news18.com newsbreak.com newscientist.com newsroom.bi newsweek.com newtoki1.org newyorker.com " +
    "nexon.com next.co.uk nextcloud.com nextdns.io nextdoor.com nexthink.cloud nextlgsdp.com " +
    "nextmillmedia.com nexusmods.com nexx360.io nfl.com nflxext.com nflximg.com nflxso.net " +
    "nflxvideo.net nfse.gov.br ngenix.net nginx.com nginx.org ngxcld.com nhentai.net nheos.com " +
    "nhk.or.jp nhl.com nhtsa.gov nianticlabs.com nic.do nic.io nic.ru nic.uk niceincontact.com " +
    "nicovideo.jp nielsen.com nih.gov nike.com nikkansports.com nikkei.com nikomu.com nine.com.au " +
    "ning.com ninisite.com ninjarmm.com nintendo.com nintendo.net nip.io nipr.mil nist.gov nj.gov " +
    "njavtv.com njtzzrvg0lwj3bsn.info nlnetlabs.nl nmrodam.com no-ip.com noaa.gov nobelprize.org " +
    "nocookie.net nodejs.org nokia.com nontondrama.vip noodlemagazine.com noon.com nordstrom.com " +
    "nordvpn.com northwestern.edu norton.com nortonalto.com nos.nl note.com notion.com notion.site " +
    "notion.so nousresearch.com nova.rs novell.com novinky.cz npmjs.com npmjs.org npr.org nps.gov " +
    "nr-data.net nrk.no nrw.de ns.ph ns1p.net nsf.gov nsone.net nssvc.net nstld.com nsw.gov.au " +
    "ntp-fireos.com ntp.br ntp.org ntppool.org ntt.net nu.nl nubank.com.br nustargame.com nvidia.com " +
    "ny.gov nyc.gov nydailynews.com nymag.com nypost.com nytimes.com nyu.edu nz.ua nzherald.co.nz " +
    "oaistatic.com oaiusercontent.com oath.cloud oclc.org ocn.ne.jp oculus.com oddspark.com odoo.com " +
    "oecd.org office.com office.net office365.com office365.us ogury.io ohchr.org ohmy.bid " +
    "ohthree.com ojogodobicho.com ok.ru okcdn.ru okdiario.com okko.tv okta.com okx.com okxxx1.com " +
    "ollama.com olx.com.br olx.pl olx.ro olx.ua olympics.com omni-dex.io omniroot.com omnitagjs.com " +
    "omtrdc.net on.aws onaudience.com ondemand.com ondigitalocean.app one.com one.one onedrive.com " +
    "onelink.me oneme.ru onenote.com onenote.net onesignal.com onet.pl onetag-sys.com onetrust.com " +
    "onetrust.io onlamp.com online-metrix.net onlyfans.com onmicrosoft.com onrender.com ons.gov.uk " +
    "onvesper.com op.gg openai.com opencode.ai opendns.com openldap.org openoffice.org openrouter.ai " +
    "opensea.io opensource.org openssl.org openstreetmap.org opensuse.org opentable.com openwebmp.com " +
    "openx.net opera-api.com opera-api2.com opera-mini.net opera.com opera.software opera.technology " +
    "operacdn.com oppo.com oppomobile.com opsgenie.com optable.co optimizely.com optimove.net " +
    "optus.com.au oracle.com oraclecloud.com oraclecloud.net orange.fr oray.com orcid.org " +
    "orderbox-dns.com oregonstate.edu oreilly.com orf.at ors.at ortb.net osano.com osha.gov osu.edu " +
    "osym.gov.tr otm-r.com otomoto.pl otto.de ouest-france.fr oup.com ouraring.com ourworldindata.org " +
    "outboundproxy.com outbrain.com outbrainimg.com outlook.com ov1o.com over-blog.com overwolf.com " +
    "ovh.com ovh.net ovhcloud.com ovscdns.com ovscdns.net owasp.org owhealth.com ox.ac.uk " +
    "oxfordjournals.org oxylabs.io ozon.ru ozone.ru p-cdn.com p-cdn.us p-msedge.net p4455.com pa.gov " +
    "packagist.org packzy.com pacloudflare.com paddypower.com padlet.com pages.dev palm.tech " +
    "palmplaystore.com paloaltonetworks.com pananames.com panasonic.com pandasecurity.com pandora.com " +
    "pangle-b.io pangle.io pantheonsite.io parallels.com paramountplus.com parastorage.com " +
    "parentsquare.com parivahan.gov.in parklogic.com parsely.com pastebin.com patch.com patreon.com " +
    "patria.org.ve paycomonline.net paylocity.com paypal.com paypal.me paypalobjects.com " +
    "paysafecard.com paywb.com pbs.org pbstck.com pbxai.com pccc.com pchome.com.tw pcloud.com " +
    "pcmag.com pcre.org pcworld.com pdf24.org peacocktv.com pearson.com pemsrv.com pendo.io " +
    "penguinrandomhouse.com people.cn people.com people.com.cn perl.com perl.org permutive.app " +
    "perplexity.ai pewresearch.org pexels.com phantom.app philips.com phncdn.com photobucket.com " +
    "photofolio.com php.net phpbb.com phys.org piano.io piccoma.com picsart.com pikabu.ru " +
    "pimpbunny.com pin.it pinduoduo.com pinimg.com pinterest.com pipopay.com pir-ns.org pitt.edu " +
    "pixabay.com pixels.com pixiepuff.ru pixiv.net pki.goog pku.edu.cn pla3.com platorelay.com " +
    "plausible.io playfabapi.com playinboss.com playinmatch88.com playrix.com playstation.com " +
    "playstation.net plesk.com plex.bz plex.direct plex.tv plos.org pluto.tv pmbmonetize.live " +
    "pmkisan.gov.in pnas.org pndsn.com podbean.com pointtoserver.com pokemon.com poki.com " +
    "politico.com politico.eu polybuzz.ai polymarket.com popsci.com porkbun.com porn300.com " +
    "pornhat.com pornhat.one pornhub.com pornhub.org porno365.golf porno666.fo pornoborshch.com " +
    "pornobrasil.com pornocarioca.com pornone.com pornpics.com porsche.com porter.in poshmark.com " +
    "poste.it postgresql.org posthog.com postimg.cc postman.com postrelease.com powerapps.com " +
    "powerbi.com powerplatform.com pphosted.com pppaid.com pr.social pravda.com.ua premierleague.com " +
    "preply.com presage.io prestashop.com prezi.com primevideo.com primis.tech princeton.edu " +
    "principal.com printercloud.com prismaaccess.com privacy-center.org privacy-mgmt.com " +
    "privacymanager.io privacyshield.gov prnewswire.com prodregistryv2.org producthunt.com " +
    "programme-tv.net progressive.com prom.ua promiedos.com.ar proofpoint.com proofpoint.us " +
    "property24.com propublica.org proquest.com protechts.net proton.me protothema.gr proximus.be " +
    "proxmox.com prtimes.jp prudential.com ps.kz pstatic.net pstatp.com psu.edu psychologytoday.com " +
    "ptgaming.ph ptt.cc pub.network publi24.ro publicnode.com pubmatic.com pubmnet.com pubnative.net " +
    "pullcf.com pullcm.com purdue.edu pure.cloud purl.org pushd.com pusher.com pushwoosh.com pushy.io " +
    "pussyboy.net pussyspace.com pv-cdn.net pvp.net pw.live pwc.com px-cloud.net pxf.io pypi.org " +
    "python.org qcloud.com qcomgeo2.com qh-cdn.com qianxun.com qlivecdn.com qlogo.cn qnap.com " +
    "qorno.com qpic.cn qq.com qq.com.cn quad9.net quago.io qualcomm.com qualtrics.com qualys.com " +
    "quantcount.com quantserve.com quantummetric.com quark.cn queniuaa.com queniuak.com queniubg.com " +
    "queniucf.com queniuck.com queniuiq.com queniukw.com queniusz.com queniuwk.cn queniuyk.com " +
    "queue-it.net quickconnect.to quicksetcloud.com quillbot.com quilvem.com quizlet.com qunar.com " +
    "quora.com qvc.com qz.com r2.dev r2zb9by05ne1mdf3-a.com r7ops.com rackcdn.com rackspace.com " +
    "rackspace.net radiofrance.fr raiffeisen.ru railway.app rainberrytv.com rajasthan.gov.in " +
    "rakuten-sec.co.jp rakuten.co.jp rakuten.com rambler.ru rapid7.com raspberrypi.org raspitova.com " +
    "rat.xxx ravm.tv rayjump.com razer.com razorpay.com rbc.ru rbxcdn.com readthedocs.io " +
    "readthedocs.org realestate.com.au realtor.com rebuyengine.com recaptcha.net reclameaqui.com.br " +
    "recruit.co.jp redbubble.com redbull.com redbus.in redcdn.pl redcross.org redd.it reddit.com " +
    "redditmedia.com redditspace.com redditstatic.com redfin.com redhat.com rediff.com redis.io " +
    "redislabs.com rednotecdn.com redtube.com redwap.sex reg.ru register.com register.it " +
    "registrar-servers.com registry.in rei.com remitly.com remotepc.com remove.bg rentalcars.com " +
    "reolink.com replit.com repubblica.it researchgate.net resolver.arpa respawn.com " +
    "restream-media.net reuters.com revcontent.com revenuecat.com reverso.net revolut.com " +
    "rfc-editor.org rfi.fr rfihub.com rg.ru rgnameserver.com ria.ru rian.ru richaudience.com " +
    "rightmove.co.uk ring.com ringcentral.com rings.solutions riotcdn.net riotgames.com ripe.net " +
    "ripn.net riskified.com rkdms.com rlcdn.com rncdn7.com rnote.com robin-flow.com robinhood.com " +
    "roblox.com roblox.net roche.com rochester.edu rocket-cdn.com rockstargames.com rokt.com roku.com " +
    "rollingstone.com romarg.com rome2rio.com root-servers.net roskazna.ru rosminzdrav.ru " +
    "rostelecom.ru rottentomatoes.com routledge.com rozetka.com.ua rqtrk.eu rrbapply.gov.in rs6.net " +
    "rsc.org rsch.jp rspamd.com rt.com rt.ru rtbcdn.ru rtbhouse.com rtbwise.com rtcfront.net rte.ie " +
    "rtesvc.com rtl.de rtmark.net rtve.es rubiconproject.com rudderstack.com ruidongcloud.com " +
    "rule34.xxx rule34video.com ruliweb.com rumble.com run.app runescape.com runnetchevvy.cyou " +
    "rusoska.live russianpost.ru rustdesk.com rustore.ru rutgers.edu rutube.ru rwth-aachen.de " +
    "ryanair.com rylkngdm.com rzd.ru rzone.de s-microsoft.com saasprotection.com saby.ru " +
    "sacdnssedge.com sacnilk.com safebrowsing.apple safedk.com safety.google sagepub.com " +
    "sahibinden.com sakura.ne.jp salesforce-scrt.com salesforce.com salesforceliveagent.com " +
    "salesmartly.com salon.com salonboard.com samba.tv sambad.com samplicio.us samsara.com " +
    "samsclub.com samsung.com samsungacr.com samsungads.com samsungapis.com samsungapps.com " +
    "samsungcloud.com samsungcloud.tv samsungcloudcdn.com samsungcloudsolution.com " +
    "samsungcloudsolution.net samsungconsent.com samsungdm.com samsungelectronics.com " +
    "samsunghealth.com samsungiotcloud.com samsungknox.com samsungnyc.com samsungosp.com " +
    "samsungpositioning.com samsungqbe.com samsungrs.com samsungweather.com sanity.io sankuai.com " +
    "santander.com.br sap.com sapo.pt sardine.ai sarkariresult.com.cm sas.com sascdn.com " +
    "satta-king-fast.com sattadpbossmatka.com sattamatka.email sattamatkajodi.com sattamatkano1.me " +
    "savefrom.net savvis.net sba.gov sbb.ch sbcglobal.net sber.ru sberbank.ru sberdevices.ru sbis.ru " +
    "sc-cdn.net sc-gw.com sc-static.net scdn.co scene7.com schneevonmorgen.com schoology.com " +
    "schwab.com science.org sciencedaily.com sciencedirect.com sciencemag.org scientificamerican.com " +
    "scmp.com scopely.io scopus.com scorecardresearch.com screenconnect.com screener.in " +
    "screenrant.com scribd.com script.ac scw.cloud se.com search-start.org searchenginejournal.com " +
    "searchengineland.com seattletimes.com sec.gov second-ns.de sectigo.com secu100.net " +
    "secureserver.net securityfocus.com securly.com sedo.com seedtag.com seek.com seekingalpha.com " +
    "segment.com segment.io selcdn.net selcloud.ru selectel.ru semanticscholar.org semasio.net " +
    "semrush.com senate.gov sendbird.com senderscore.com sendgrid.net sensic.net sentinelone.net " +
    "sentry-cdn.com sentry.io sephora.com serpro.gov.br servedbyopenx.org servenobid.com server-he.de " +
    "serverdata.net serveriai.lt service-now.com service-public.fr service.gov.uk servidoresdns.net " +
    "serving-sys.ru serviporno.com sex-studentki.team sex-studentki.vodka sexalarab.com " +
    "sexmupxinh.net sexnyk.com sexvid.xxx sexvid1.com sexvietdam.blog sexwabs.com sexybluefilm.com " +
    "seznam.cz sfdc.net sfdcfc.net sfgate.com sfmc-content.com sfmc-marketing.com sfr.fr sfu.ca " +
    "sfx.ms shaalaa.com shahvani.com shalltry.com share-dns.com share.google sharepoint.com " +
    "sharepointonline.com sharethis.com sharethrough.com shawcable.net shazam.com shein.com " +
    "shiabank.com shifen.com shodan.io shop.app shopee.co.id shopee.co.th shopee.com.br shopee.com.my " +
    "shopee.io shopee.ph shopee.sg shopee.tw shopee.vn shopeemobile.com shopify.com shopifycdn.com " +
    "shopifycloud.com shopifynetwork.com shopifysvc.com shopsy.in shorttv.live shorturl.at " +
    "shutterfly.com shutterstock.com si.com si.edu sibforms.com sicredi.com.br siemens.com siemens.de " +
    "signal.org signalr.net signifyd.com similarweb.com simontokx.asia simpcity.cr simperium.com " +
    "simpli.fi simplisafe.com sina.cn sina.com.cn sinaedge.com sinaimg.cn singular.net sinoptik.ua " +
    "sinsay.com siol.net siriusxm.com site.com site777.jp siteforce.com siteimproveanalytics.io " +
    "sitescout.com sjtu.edu.cn sjv.io skelbiu.lt sketchfab.com sketchup.com skimresources.com " +
    "skipthegames.com skokka.com skroutz.gr sky.com sky.it skycdn.it skyhigh.cloud skynet.be " +
    "skype.com skyscanner.net skysports.com sl-reverse.com slack-edge.com slack.com slackb.com " +
    "slashdot.org slate.com slideshare.net sliide.cloud smaato.net smadex.com smailru.net " +
    "smallpdf.com smartadserver.com smartsheet.com smartthings.com smh.com.au smi2.net smi2.ru " +
    "smile.io smilewanted.com smithsonianmag.com smooch.io smugmug.com smythstoys.com snapchat.com " +
    "snapcraft.io snapkit.com snaptik.app sng.link snopes.com snowflake.com snowflakecomputing.com " +
    "snssdk.com so.com socdm.com sofascore.com softbank.jp softether-network.net softonic.com " +
    "sogou.com sohu.com sondakika.com sonicwall.com sonobi.com sonos.com sony.com sony.tv " +
    "sooplive.com sophos.com sophosxl.net sotwe.com soundcloud.com sourceforge.net southwest.com " +
    "sozcu.com.tr space.com spaceship.com spaceweb.pro spaceweb.ru spacex.com spaggiari.eu " +
    "spamhaus.org spankbang.com sparteo.com spb.ru spbycdn.com spdns.de spectrum.com spectrum.net " +
    "speedtest.net speedtestcustom.com spglobal.com spiegel.de splashtop.com split.io splunkcloud.com " +
    "splunkdev.net spo-msedge.net sport24.gr sportradar.com sports.ru sportskeeda.com sportybet.com " +
    "spot.im spotify.com spotifycdn.com spov-msedge.net spreaker.com springer.com springserve.com " +
    "sprinklr.com sprinthost.ru sproutsocial.com sqlite.org square.site squarespace.com " +
    "squarespacedns.com squareup.com squid-cache.org srf.ch srmdata.com ss.com ssa.gov " +
    "ssl-images-amazon.com ssl.com sslip.io ssrn.com ssstik.io stackadapt.com stackdns.com " +
    "stackexchange.com stackoverflow.com standard.co.uk stanford.edu starbucks.com starfall.com " +
    "starlink.com starmakerstudios.com startappservice.com staseraintv.com statcounter.com state.gov " +
    "static.microsoft staticdj.com staticflickr.com statista.com statsigapi.net statuspage.io " +
    "stbid.ru steamcommunity.com steamconnecttest.com steamcontent.com steampowered.com " +
    "steamserver.net steamstatic.com stern.de stickyadstv.com stlouisfed.org straitstimes.com " +
    "strato.de stratoserver.net strava.com streamabc.link streamtheworld.com strip2.co stripchat.com " +
    "stripe.com stripe.network stripecdn.com strln.net strpst.com stspg-customer.com studentaid.gov " +
    "studocu.com stuff.co.nz stumbleupon.com su89-cdn.net subito.it substack.com sueddeutsche.de " +
    "sumup.com sun.com sundaysky.com suno.com supabase.co supabase.com superbet.ro supercdn.ru " +
    "supercell.com superhosting.bg superporn.com supersonicads.com supertms.com supjav.com " +
    "supportview.com sureserver.com surfshark.com suruga-ya.jp surveymonkey.com susercontent.com " +
    "sussybaka.info sussybaka.online sussybaka.org sussybaka.store suumo.jp svc.ms svt.se sway.com " +
    "sweb.ru swishapps.ai swr.de swrve.com sxyprn.com symantec.com symcb.com symcd.com " +
    "syncingbridge.com syncthing.net synology.com synology.me syosetu.com syosetu.org " +
    "system-monitor.com systemdns.com t-bank-app.ru t-ipconnect.de t-mobile.com t-msedge.net " +
    "t-online.de t-s1-msedge.net t.co t.me tabelog.com tableau.com tabletcaptiveportal.com " +
    "tabletki.ua taboola.com tabor.ru tagesschau.de tagesspiegel.de tailscale.com takeaway.com " +
    "taktube.net talkie-ai.com tally.so tamildhool.tech tamilsexzone.com tamu.edu tandfonline.com " +
    "tanium.com taobao.com tapad.com tappx.com target.com tass.ru tawk.to taxssp.com tbank.ru " +
    "tbcache.com tbs.co.jp tcgplayer.com tdnsstic1.cn tdnsv5.com tdnsv6.com tdnsvod1.cn tds.net " +
    "teacherspayteachers.com teads.tv tealiumiq.com teamviewer.com techcrunch.com techlab-cdn.com " +
    "technologyreview.com technorail.com technoratimedia.com techradar.com techtarget.com ted.com " +
    "teepublic.com telecid.ru telefonica.com telefonica.de telegra.ph telegraaf.nl telegram.me " +
    "telegram.org telegraph.co.uk telekom.de telekom.net telenet.be telephony.goog telogis.com " +
    "telstra.com telstra.net temporary.site temu.com tenable.com tencent-cloud.net tencent.com " +
    "tencentclb.com tenda.com.cn tendawifi.com tenki.jp tenor.com terabox.com termly.io termsfeed.com " +
    "terra.com.br tesco.com tesla.com tesla.services test-cdn-kkk.com test-uz.ru testbook.com " +
    "texas.gov tf1.fr tfkc.de tfl.gov.uk tgju.org tgvsarm.com thawte.com the-ozone-project.com " +
    "theatlantic.com theblowers.com theconversation.com thedailybeast.com thefreedictionary.com " +
    "theglobeandmail.com theguardian.com thehill.com thehindu.com thejeu.com thelancet.com " +
    "themeforest.net themegrill.com themeisle.com themoviedb.org thenai.org thenextweb.com " +
    "theplanet.com thepoizon.ru theqoo.net therapservices.net theregister.co.uk theregister.com " +
    "thescore.com thestar.com thestar.com.my thesun.co.uk thetimes.co.uk thetimes.com " +
    "thetrainline.com theverge.com thingiverse.com thisvid.com thomsonreuters.com thousandeyes.com " +
    "threads.com threads.net threatlocker.com threema.ch thrtle.com thscore99.com thunderbird.net " +
    "ti.com ticketmaster.com tidal.com tiktok-row.net tiktok.com tiktokcdn-eu.com tiktokcdn-us.com " +
    "tiktokcdn.com tiktokglobalshopv.com tiktokio.com tiktokpangle-b.us tiktokpangle-cdn-us.com " +
    "tiktokpangle.us tiktokrow-cdn.com tiktokv.com tiktokv.eu tiktokv.us tiktokw.us tilda.ws time.com " +
    "timeanddate.com timeout.com timesofisrael.com timeweb.ru tinder.com tinkercad.com tinkoff.ru " +
    "tinypass.com tinyurl.com tiqcdn.com tizen.org tjk.org tjsp.jus.br tk0x1.com tld-servers.ru " +
    "tlivecdn.com tlivesdk.com tm-azurefd.net tmall.com tmdb.org tmtreader.com tmweb.ru tmz.com " +
    "tnaflix.com tns-counter.ru toasttab.com tobsnssdk.com today.com todoist.com tokopedia.com " +
    "tokyomotion.net tollbit-host.com tomshardware.com topdns.me topgirl.co torob.com torproject.org " +
    "tospotify.com toutiao.com toyhou.se toyota.com tp-link.com tplinkcloud.com tplinknbu.com " +
    "tplinkra.com tpnet.pl tq-tungsten.com tradingeconomics.com tradingview.com tradplusad.com " +
    "trafficjunky.net trafficmanager.net tranche.finance transip.nl translate.goog transmit.live " +
    "transsion-os.com traveloka.com trbcdn.net treasury.gov trellix.com trello.com tremorhub.com " +
    "trendmicro.com trendyol.com tribalfusion.com trilltrill.jp trimble.com trip.com " +
    "tripadvisor.co.uk tripadvisor.com tripcdn.com tripgslb.com tripledotapi.com triplinkintl.com " +
    "tripod.com tritondigital.com triunfobet.com trkn.us truecaller.com truecar.com trueconf.net " +
    "trulia.com trustarc.com truste.com trustedstack.com trusteer.com trustindex.io trustpilot.com " +
    "ts.net tsc.go.ke tse.jus.br tsinghua.edu.cn tsyndicate.com ttcdn-us.com ttdns2.com ttdns3.com " +
    "ttlivecdn.com ttoverseaus.net ttvnw.net ttwstatic.com tube8.fr tubemogul.com tubi.io tubi.video " +
    "tubidy.llc tubitv.com tufts.edu tum.de tumblr.com tunein.com tupi.fm turbo.az turkiye.gov.tr " +
    "turn.com turnitin.com tutu.ru tuyaeu.com tuyaus.com tvinteractive.tv tvoe-porno.click " +
    "tvsquared.com tvtropes.org tw1.ru twc.com twilio.com twimg.com twingate.com twinrdengine.com " +
    "twitch.tv twitter.com twkan.com twnodes.com twpornstars.com twtrdns.net txlivecdn.com txnhh.com " +
    "tynt.com typeform.com typekit.com typekit.net typepad.com typing.com u-tokyo.ac.jp ualberta.ca " +
    "ubc.ca uber.com ubereats.com ubi.com ubisoft.com ubnt.com ubs.com ubuntu.com uc.cn ucdavis.edu " +
    "uchi.ru uchicago.edu uci.edu ucl.ac.uk ucla.edu ucoz.ru ucsb.edu ucsc.edu ucsd.edu ucsf.edu " +
    "ucweb.com udag.de udel.edu udemy.com udn.com uefa.com ueiwsp.com ufileos.com ufl.edu uga.edu " +
    "ugnas.com uhc.com ui-dns.com ui.com uidai.gov.in uiowa.edu uisp.com uiuc.edu uk.com uk.net " +
    "ukdevilz.com ukg.net ultimate-guitar.com ultradns.com ultradns.net ultradns2.com umass.edu " +
    "umbrella.com umd.edu umeng.com umich.edu umn.edu un.org unam.mx unc.edu undertone.com undp.org " +
    "unep.org unesco.org unfccc.int unhcr.org uni-bonn.de uni-heidelberg.de unicef.org unicode.org " +
    "unimelb.edu.au unioneeu.com uniqlo.com unisoc.com unisys.com united.com unity.com unity3d.com " +
    "unity3dusercontent.com univie.ac.at uniview.com unl.edu unmsapp.com unpkg.com unrealengine.com " +
    "unrulymedia.com unsplash.com unsw.edu.au unwomen.org uol.com.br uoregon.edu up.gov.in " +
    "upcloudlb.com upenn.edu ups.com upskirt.tv upwork.com uq.edu.au urbanairship.com " +
    "urbandictionary.com ureca-lab.com uribl.com urldefense.com us.com usa.gov usatoday.com " +
    "usbank.com usc.edu uscis.gov uscourts.gov usda.gov useinsider.com usel.pro usembassy.gov " +
    "userapi.com usercentrics.eu usercontent.goog usercontent.microsoft usertrust.com userway.org " +
    "usf.edu usgovcloud.microsoft usgovcloudapi.net usgovtrafficmanager.net usgs.gov usnews.com " +
    "usp.br usps.com uspto.gov ustream.tv utah.edu utexas.edu utoronto.ca utorrent.com uu.nl " +
    "uuidksinc.net uw.edu uwaterloo.ca uxfeedback.ru v-videoapp.com v0cdn.net va.gov vanderbilt.edu " +
    "vanguard.com vanityfair.com vanityfair.it variety.com varzesh3.com varzesh3.ir vatican.va " +
    "vaticannews.va vbnmhjlp.com vcmdiawe.com vdo.ai vecdnlb.com vecteezy.com vedcdnlb.com " +
    "vedomosti.ru vedsalb.com veeam.com venmo.com ventraip.net.au venturebeat.com vercel-dns-013.com " +
    "vercel-dns-016.com vercel-dns-017.com vercel-dns-3.com vercel-dns.com vercel.app vercel.com " +
    "verify.hn verisign.com verisign.net verisoul.ai verizon.com verkada-lan.com verkada.com " +
    "vervegroup.cloud vervegroupinc.net ves.io vg.no viafoura.co viber.com vice.com " +
    "victoriassecret.com vidaahub.com vidazoo.com videolan.org videotron.ca videoxx.com vidiq.com " +
    "vietjack.com vigo.tech vimeo.com vimeocdn.com vinted.co.uk vinted.com vinted.fr viralan.space " +
    "viralkand.com virgilio.it virginia.edu virginia.gov virginm.net virtualbox.org virtualearth.net " +
    "virtualmin.com virustotal.com visa.cn visa.com vistaprint.com visualcapitalist.com " +
    "visualstudio.com visualwebsiteoptimizer.com vivinavi.com vivo.com vivo.com.br vivo.com.cn " +
    "vivoglobal.com vivox.com vizio.com vk-analytics.ru vk.com vk.ru vkontakte.ru vkplay.ru " +
    "vkuser.net vkuserphoto.ru vkusvill.ru vkvideo-cdn.ru vkvideo.ru vmware.com vnexpress.net " +
    "vnsextop1.com voanews.com vodafone-ip.de vodafone.de vogue.com volces.com volcfcdndvs.com " +
    "volcfcdndvs1.com volcgslb.com volcgtm.com volvocars.com vonedge.com voodoo-gaming.io voskhod.ru " +
    "vox.com voximplant.com vpsvc.com vrbo.com vrt.be vscode-cdn.net vseinstrumenti.ru vt.edu vtb.ru " +
    "vtex.com vtwenty.com vu.edu.pk vungle.com vzwwo.com w3.org w3schools.com w55c.net wa.gov wa.link " +
    "wa.me wac-dc-msedge.net wac-msedge.net waipu.tv walgreens.com walkme.com wallapop.com walmart.ca " +
    "walmart.com walmartimages.com wampserver.com wanadoo.fr wandera.com wargaming.net warnerbros.com " +
    "warthunder.com wasabisys.com washington.edu washingtonpost.com watchguard.com wattpad.com " +
    "wayfair.com wayground.com waze.com wb.gov.in wb.ru wbbasket.ru wbx2.com wcdnga.com wdr.de " +
    "weather.com weather.gov weatherbug.net weathernews.jp web.app web.de web.dev " +
    "webcontentassessor.com webdav.org webempresa.eu webengage.com webex.com webflow.com webflow.io " +
    "webgo.de webhostbox.net webmd.com webnovel.com weborama.fr webrootcloudav.com webs.com " +
    "website-files.com websitewelcome.com websupport.sk webuntis.com wechat.com weebly.com " +
    "weforum.org weibo.cn weibo.com wellsfargo.com welt.de weplayapp.com westernunion.com " +
    "wetransfer.com wetter.com wetteronline.de whatsapp.com whatsapp.net whecloud.com whitehouse.gov " +
    "who.int wikia.com wikibooks.org wikidata.org wikidot.com wikihow.com wikimedia.org wikipedia.com " +
    "wikipedia.org wikiquote.org wikisource.org wiktionary.org wildberries.ru wiley.com willhaben.at " +
    "windows.com windows.net windowsupdate.com windy.com winner.bet wipo.int wired.com wireshark.org " +
    "wisc.edu wise.com wiselg.com wistia.com withgoogle.com withings.net wix.com wixdns.net " +
    "wixsite.com wixstatic.com wn.com wnacg.com wolt.com wondershare.com wonporn.com woocommerce.com " +
    "wordfence.com wordpress.com wordpress.org wordreference.com wordwall.net workdaysuv.com " +
    "workers.dev worldbank.org worldcat.org worldnic.com worldtimeserver.com wowhead.com wowscale.com " +
    "wp.com wp.me wp.pl wpastra.com wpengine.com wpguardian.com wpguardian.io wps.cn wps.com " +
    "wpscdn.cn wpscdn.com wpsdns.com wscdns.com wscvip.cn wsdvs.com wsglb0.com wshareit.com " +
    "wshifen.com wsj.com wsu.edu wswebcdn.com wswebpic.com wtr-lab.com wtxcdn.com wufoo.com " +
    "wunderground.com wurl.com wustl.edu www.gov.br www.gov.cn www.gov.pl www.gov.uk www.nhs.uk " +
    "wxlivecdn.com wyzecam.com x-cdn-static.com x.ai x.com x5.ru x9fnzrtl4x8pynsf.com xbox.com " +
    "xboxlive.com xboxservices.com xcal.tv xda-developers.com xe.com xero.com xerox.com xfinity.com " +
    "xhaccess.com xham.live xhamster.com xhamster.desi xhamster1.desi xhamster19.com xhamster2.com " +
    "xhamster46.desi xhamsterlive.com xhcdn.com xhco.live xhfanclub.com xhfuck.com xhit.life " +
    "xhmedia.today xhmediacdn.com xhname.com xhonline.live xhopen.com xhscdn.com xhsocial.com " +
    "xhspot.com xhstream.com xhwide.com xhworks.live xhzone.life xiaohongshu.com xiaomi.com " +
    "xiaomi.net ximalaya.com xincache.com xing.com xinhuanet.com xkcd.com xmlsoft.org " +
    "xn--12c1ezaww.com xn--18-3qi3cza3b2a2dxc4b9a.com xn--42cf7cgd7gxbd4m7c.cc xn--l3ca4b6dsc1b.com " +
    "xn--ngstr-lra8j.com xnhau.foo xnhau.pink xnhau.pub xnxx-arabic.com xnxx-cdn.com xnxx.com xnxx.es " +
    "xnxx.health xnxx.tv xnxx2.com xnxxvideos.me xorgasmo.com xorza.vip xosodaiphat.com xpaja.net " +
    "xserver.jp xsmn.mobi xtracloud.cn xtracloud.net xundns.com xvideos-ar.com xvideos-cdn.com " +
    "xvideos.com xvideos.es xvideos2.com xvideos3.com xvideosbr.blog xvv1deos.com xxpkg.com " +
    "xxx18hot.com xxxbp.tv xxxbule.com xxxhindi.to xxxpostpic.org xxxvideo.link y2mate.gs ya.ru " +
    "yaeby.dad yahoo.cloud yahoo.co.jp yahoo.com yahoo.net yahoodns.net yale.edu yammer.com yandex.by " +
    "yandex.com yandex.com.tr yandex.kz yandex.net yandex.ru yandex.uz yandexcloud.net yastatic.net " +
    "yasyadong03.tv yasyadong04.tv yccdn.ru yclients.cloud ycombinator.com yeastar.com yellowblue.io " +
    "yelp.com yesstyle.com yg5sjx5kzy.com yieldmo.com yimg.com yimg.jp yle.fi ymmobi.com yna.co.kr " +
    "ynet.co.il yomiuri.co.jp yospace.com yotpo.com youboranqs01.com youdao.com youjizz.com youku.com " +
    "youngjoygame.com youporn.com your-server.de your-storagebox.de your-storageshare.de " +
    "youradchoices.com youronlinechoices.com youronlinechoices.eu youtest.me youtu.be " +
    "youtube-nocookie.com youtube.com youversionapi.com yp.to yr.no ys7.com ytimg.com yumpu.com " +
    "yximgs.com zalan.do zalando.de zalando.fr zalando.it zalo.me zaloapp.com zapier.com zara.com " +
    "zbporn.tv zdassets.com zdf.de zdnet.com zdnscloud.cn zdnscloud.com zdxcloud.net zearn.org " +
    "zeasn.tv zebawy.com zedge.net zefrdata.com zeit.de zend.com zendesk.com zenecn.net zenlogic.net " +
    "zenodo.org zeotap.com zeta-ai.io zetaglobal.io zetaglobal.net zeturf.fr zhihu.com zijieapi.com " +
    "zillow.com zimbra.com zimperium.com zlib.net zmaticoo.com zoho.com zoho.eu zohocdn.com " +
    "zol.com.cn zomato.com zoneedit.com zoom.com zoom.us zoominfo.com zotero.org zozo.jp zpath.net " +
    "zscaler.com zscaler.net zscalerthree.net zscalertwo.net zscloud.net ztomy.com zuoan966.com " +
    "zwyr157wwiu6eior.com zynga.com zyxel.com";
  var POPULAR_DOMAIN_SET = {};
  POPULAR_DOMAINS_TEXT.split(" ").forEach(function (d) {
    if (d) POPULAR_DOMAIN_SET[d] = 1;
  });

  // Pure: the popularity stand-down verdict for one
  // host — { domain, host } or null. See the rule
  // above. Platform tenant hosts return null here;
  // their own lane is the door.
  function popularStandDownForHost(host) {
    var h = String(host == null ? "" : host).toLowerCase()
      .trim().replace(/:\d+$/, "").replace(/\.$/, "");
    if (!h || h.indexOf(".") === -1) return null;
    var reg = registrableDomain(h);
    if (!reg || !POPULAR_DOMAIN_SET[reg]) return null;
    if (platformForHost(h)) return null;
    if (h === reg) return { domain: reg, host: h };
    var prefix = h.slice(0, h.length - reg.length - 1);
    if (prefix && prefix.indexOf(".") === -1 &&
        h.slice(h.length - reg.length - 1) === "." + reg) {
      return { domain: reg, host: h };
    }
    return null;
  }

  function isPopularHost(host) {
    return !!popularStandDownForHost(host);
  }

  // Pure: the popularity hit for one payload row,
  // from its host, its URLs, or its domain. A
  // platform tenant row is exempt by construction
  // (popularStandDownForHost refuses tenant hosts);
  // the pd.platform check is the belt.
  function popularHitForRow(pd) {
    if (!pd || pd.platform) return null;
    var byHost = popularStandDownForHost(pd.host || "");
    if (byHost) return byHost;
    var urls = (pd.urls && pd.urls.length)
      ? pd.urls : (pd.url ? [pd.url] : []);
    for (var i = 0; i < urls.length; i++) {
      var hit = popularStandDownForHost(hostOfUrl(urls[i]));
      if (hit) return hit;
    }
    return popularStandDownForHost(pd.domain || "");
  }


  // Pure: fold the redirect walk's chains into NEW domain
  // descriptors. A chain is the background worker's walk
  // result shape: { url, chain: [source, hop, ..., final] }.
  // Every hop past the source whose registrable domain is
  // not already known — not a payload domain, not the
  // sender's, not collected from an earlier chain —
  // becomes one descriptor carrying its full chain as
  // evidence and its benign verdict. Known domains are
  // skipped silently: a hop back onto a listed domain
  // adds nothing.
  function collectRedirectDomains(a, chains) {
    var out = [];
    if (!a || !Array.isArray(chains)) return out;
    var known = {};
    payloadDomainList(a).forEach(function (g) {
      known[g.domain] = 1;
    });
    var senderRg = senderRegistrableDomain(a);
    if (senderRg) known[senderRg] = 1;
    (a.payloadDomains || []).forEach(function (pd) {
      if (pd && pd.domain) known[pd.domain] = 1;
    });
    var today = new Date().toISOString().slice(0, 10);
    chains.forEach(function (w) {
      var chain = w && (w.chain || w.hops);
      if (!Array.isArray(chain) || chain.length < 2) return;
      var parent = registrableDomain(hostOfUrl(chain[0]));
      for (var i = 1; i < chain.length; i++) {
        var host = hostOfUrl(chain[i]);
        if (!host) continue;
        var dom = registrableDomain(host);
        if (!dom || known[dom]) continue;
        known[dom] = 1;
        out.push({
          domain: dom, host: host, url: String(chain[i]),
          parentDomain: parent,
          viaRedirect: {
            parentDomain: parent,
            sourceUrl: String(chain[0]),
            targetUrl: String(chain[i]),
            chain: chain.map(function (u) { return String(u); }),
            checkedDate: today
          },
          // A popular destination (Tranco top-5,000,
          // host rule applied) is a benign, lane-less
          // row like the hand-listed platforms; the
          // popular marker lets the panel fold it with
          // the popularity note, not the decoy line.
          benign: isBenignRedirectDomain(dom) ||
            !!popularStandDownForHost(host),
          popular: !!popularStandDownForHost(host)
        });
      }
    });
    return out;
  }

  // Trace the walk's finds: benign destinations pass
  // through as lane-less rows (the panel shows where the
  // link ended up); the rest get the full payload trace
  // with their redirect chain attached. Appends to
  // a.payloadDomains and resolves the new rows. NEVER
  // rejects.
  function traceRedirectDomains(a, found) {
    if (!a || !Array.isArray(found)) {
      return Promise.resolve([]);
    }
    var jobs = found.map(function (f) {
      if (f.benign) {
        var row = emptyPayloadRow(f.domain);
        row.host = f.host;
        row.url = f.url;
        row.urls = [f.url];
        row.benign = true;
        row.popular = !!f.popular;
        row.viaRedirect = f.viaRedirect;
        return Promise.resolve(row);
      }
      return tracePayloadDomain(a, f, {
        viaRedirect: f.viaRedirect
      });
    });
    return Promise.all(jobs).then(function (rows) {
      a.payloadDomains = (a.payloadDomains || []).concat(rows);
      return rows;
    }).catch(function () { return []; });
  }

  // --- The redirect resolver (v1.0.97: ported from the
  // Gmail build's 1.0.90 release) --------------------------
  // The owner's call, Dec 21 2026, from his live test of
  // THIS build's panel on a tinyurl.com payload link: the
  // panel aimed the Registrar and Host lanes at
  // tinyurl.com, and his verdict was "I don't think
  // tinyurl.com is the correct target." It is not — a
  // shortener only redirects; the complaint target is
  // the destination.
  //
  // There is deliberately NO shortener list. Resolution
  // IS the detection method: the panel walks the message
  // links' redirect chains (automatically since
  // v1.0.98 — the walk below), so any
  // payload link — shortener, open redirector, wrapper —
  // whose chain ends on a DIFFERENT registrable domain
  // is a redirect case, and a list would catch nothing
  // the walk misses.
  //
  // Pure: the stand-downs a set of walk chains proves —
  // one per payload domain whose chain ends on another
  // registrable domain. A chain that fails, dies, or
  // stays on its own domain proves nothing and yields
  // no entry: the row then keeps its current behavior
  // untouched (the fallback is the row as it stands).
  function redirectStandDowns(a, chains) {
    var out = [];
    if (!a || !Array.isArray(chains)) return out;
    var groups = {};
    payloadDomainList(a).forEach(function (g) {
      groups[g.domain] = 1;
    });
    var seen = {};
    var today = new Date().toISOString().slice(0, 10);
    chains.forEach(function (w) {
      var chain = w && (w.chain || w.hops);
      if (!Array.isArray(chain) || chain.length < 2) return;
      var srcDom = registrableDomain(hostOfUrl(chain[0]) || "");
      var finDom = registrableDomain(
        hostOfUrl(chain[chain.length - 1]) || "");
      if (!srcDom || !finDom || srcDom === finDom) return;
      if (!groups[srcDom] || seen[srcDom]) return;
      seen[srcDom] = 1;
      out.push({
        domain: srcDom,
        destinationDomain: finDom,
        sourceUrl: String(chain[0]),
        targetUrl: String(chain[chain.length - 1]),
        chain: chain.map(function (u) { return String(u); }),
        checkedDate: today
      });
    });
    return out;
  }

  // Apply one stand-down to its payload row: the row's
  // lanes were aimed at a domain that only redirects,
  // so they come down — every complaint, form lane and
  // evidence object the trace built for the row — and
  // the destination goes on the row as redirectsTo (the
  // panel folds the row on it; the destination's own
  // row, traced from the same chains, carries the
  // lanes). The traced facts (registrarInfo, hostInfo)
  // stay on the row as evidence. Returns the row.
  function applyRedirectStandDown(pd, sd) {
    if (!pd || !sd) return pd;
    pd.redirectsTo = {
      domain: sd.destinationDomain,
      sourceUrl: sd.sourceUrl,
      targetUrl: sd.targetUrl,
      chain: sd.chain,
      checkedDate: sd.checkedDate
    };
    pd.registrarComplaint = null;
    pd.registrarFormLane = null;
    pd.registrarFormEvidence = null;
    pd.registrarShortEvidence = null;
    pd.platformComplaint = null;
    pd.platformFormEvidence = null;
    pd.hostComplaint = null;
    pd.hostFormEvidence = null;
    pd.hostCloudflare = null;
    pd.hostHidden = false;
    pd.hostIsMailDesk = false;
    return pd;
  }

  // --- Payload domains (v1.0.95) --------------------------
  // Until this build the link side had exactly ONE lane:
  // a hosting complaint for the primary link (a.urls[0]),
  // host only, never its registrar — and nothing at all
  // for any other link, or for any domain hiding behind a
  // redirect. The Nov 27 2026 eyefix.fun case proved the
  // gap end to end: the message's links sat on the sender's
  // own router domain, which redirected the buy link to
  // brindlelane.com (bot-gated session URL) and another
  // link to traincargrain.com (a fake-unsubscribe app) —
  // two domains the addon could not even see, both
  // reported by hand. This block gives EVERY distinct
  // payload domain the pair of lanes the sender gets:
  // a registrar lane (domain RDAP -> abuse email, or the
  // matching form lane when that registrar is a form-only
  // desk) and a host lane (the link host's treatment,
  // Cloudflare-hidden case included). The sender's own
  // registrable domain is listed but marked covered — its
  // lanes already stand above; duplicating them would
  // invite duplicate sends. Redirect targets join through
  // collectRedirectDomains + traceRedirectDomains when
  // the panel walks a redirect (the walk itself is
  // the background worker's; since v1.0.99 it runs
  // only for a link the user explicitly clicks —
  // per-link permission, after ATN rejected 1.0.98's
  // automatic walk — gated by the network-lookups
  // opt-in).
  var PAYLOAD_DOMAIN_CAP = 6;

  function senderRegistrableDomain(a) {
    if (!a) return null;
    var d = registrableDomain(a.senderDomain || "");
    if (d) return d;
    var m = senderEmail(a.from).match(/@([\w.-]+)/);
    return m ? registrableDomain(m[1]) : null;
  }

  // Pure: the message's payload domains — every distinct
  // registrable domain among the extracted URLs, grouped
  // in first-appearance order with the first host and URL
  // seen for each. Mailbox-provider infrastructure (the
  // PROVIDER_WHITELIST hosts) is not payload and never
  // appears. The sender's own domain DOES appear (the
  // panel marks it covered); asset URLs count — an image
  // host is part of the operation's footprint too. v1.0.98:
  // a group whose URLs are ALL furniture (analyze's
  // link-type classification) is marked furnitureOnly —
  // it stays listed as footprint evidence, but the trace
  // builds it no complaint lanes.
  function payloadDomainList(a) {
    var out = [];
    if (!a || !a.urls) return out;
    var byDomain = {};
    a.urls.forEach(function (u) {
      var host = hostOfUrl(u);
      if (!host || host.indexOf(".") === -1) return;
      if (whitelisted(host)) return;
      var dom = registrableDomain(host);
      if (!dom || dom.indexOf(".") === -1) return;
      var e = byDomain[dom];
      if (!e) {
        e = { domain: dom, host: host, url: String(u), urls: [] };
        byDomain[dom] = e;
        out.push(e);
      }
      if (e.urls.indexOf(String(u)) === -1) {
        e.urls.push(String(u));
      }
    });
    // v1.0.98: the group's representative URL is its first
    // PAGE URL — a group mixing a payload page with a
    // borrowed image or a tracking pixel on the same
    // domain reports the page, never the picture (the
    // pixel can even precede the page in a.urls: it is no
    // asset by extension, so leadWithPages leaves it in
    // front). A group with no page URL at all is
    // furniture-only.
    out.forEach(function (e) {
      var pageUrl = null;
      e.urls.forEach(function (u) {
        if (!pageUrl && !isFurnitureUrl(a, u)) pageUrl = u;
      });
      e.furnitureOnly = !pageUrl;
      if (pageUrl) e.url = pageUrl;
    });
    return out;
  }

  function emptyPayloadRow(domain) {
    return {
      domain: domain, host: domain, url: null, urls: [],
      coveredBySender: false, benign: false, bystander: false,
      furnitureOnly: false, dressing: null, popular: null,
      viaRedirect: null, redirectsTo: null,
      registrarInfo: null, registrarFormLane: null,
      registrarComplaint: null, registrarFormEvidence: null,
      registrarShortEvidence: null,
      platform: null, platformComplaint: null,
      platformFormEvidence: null,
      hostInfo: null, hostComplaint: null, hostFormEvidence: null,
      hostHidden: false, hostCloudflare: null,
      hostIsMailDesk: false
    };
  }

  // --- Payload domain roles (v1.0.96 RC05) ---------------
  // The owner's RC04 live-test complaint: the payload
  // section presented every domain identically — a flat
  // stream of Registrar/Host lanes — but each domain
  // plays a different ROLE in the message and nothing
  // said which. (A count summary was proposed and
  // rejected; the roles are the fix.) payloadDomainRole
  // derives ONE short factual label per row from signals
  // the analyzer already holds — never an inference
  // dressed as a finding:
  //   * the row's own non-furniture URLs name a document
  //     or download file -> "Hosts the linked PDF" /
  //     "Hosts the linked file (ZIP)";
  //   * a wrapper/tracker URL in the message (a
  //     DRESSING_HOSTS wrapper or tracker host — Trend
  //     Micro's urlprotect is the live shape) carries
  //     this domain as the destination embedded in its
  //     query string -> "The wrapped link lands here";
  //   * the row came from the redirect walk and its URL
  //     is the chain's last hop -> "Redirects lead here";
  //     an earlier hop -> "Redirect hop";
  //   * none of the above -> "Linked in this message".
  // The strongest signal wins, in that order: hosting
  // and landing outrank a plain link. Pure: reads only
  // the analysis and the row.
  var PAYLOAD_FILE_EXTS = {
    pdf: 1, doc: 1, docx: 1, xls: 1, xlsx: 1, ppt: 1,
    pptx: 1, zip: 1, rar: 1, "7z": 1, tar: 1, gz: 1,
    bz2: 1, exe: 1, msi: 1, dmg: 1, apk: 1, iso: 1,
    jar: 1
  };

  // The document/download type a URL's path names, as
  // the uppercase extension ("PDF", "ZIP", ...), or
  // null. Media and style assets are isAssetUrl's set,
  // not this one — a hotlinked image is furniture, not
  // a linked file.
  function payloadLinkedFileType(u) {
    var p = String(u || "").split(/[?#]/)[0].toLowerCase();
    var m = p.match(/\.([a-z0-9]{2,4})$/);
    if (!m || !PAYLOAD_FILE_EXTS[m[1]]) return null;
    return m[1].toUpperCase();
  }

  // The destination a wrapper/tracker URL carries in
  // its own query string, decoded — urlprotect's shape
  // is ?url=https%3a%2f%2f<destination>&... The value
  // may be encoded more than once; a few decode passes
  // at most, stopping as soon as a pass changes nothing.
  // The first query value that decodes to an http(s)
  // URL wins. Null when the URL carries none — most
  // tracker URLs name their destination in a path
  // token instead, and then there is nothing factual
  // to read.
  function embeddedUrlDestination(u) {
    var s = String(u || "");
    var qi = s.indexOf("?");
    if (qi === -1) return null;
    var pairs = s.slice(qi + 1).split("#")[0].split("&");
    for (var i = 0; i < pairs.length; i++) {
      var eq = pairs[i].indexOf("=");
      if (eq === -1) continue;
      var v = pairs[i].slice(eq + 1);
      for (var d = 0; d < 3; d++) {
        if (/^https?:\/\//i.test(v)) return v;
        var dec = null;
        try { dec = decodeURIComponent(v); }
        catch (e) { break; }
        if (dec === v) break;
        v = dec;
      }
      if (/^https?:\/\//i.test(v)) return v;
    }
    return null;
  }

  // Pure: the role label for one payload row, or null
  // when there is no row to label. See the block
  // comment above for the signals and their order.
  function payloadDomainRole(a, pd) {
    if (!a || !pd || !pd.domain) return null;
    // Hosting: the row's own page URLs (furniture never
    // counts — a borrowed image is not a hosted file).
    var urls = (pd.urls && pd.urls.length)
      ? pd.urls : (pd.url ? [pd.url] : []);
    for (var i = 0; i < urls.length; i++) {
      if (isFurnitureUrl(a, urls[i])) continue;
      var ft = payloadLinkedFileType(urls[i]);
      if (ft) {
        return ft === "PDF"
          ? "Hosts the linked PDF"
          : "Hosts the linked file (" + ft + ")";
      }
    }
    // Landing: a wrapper/tracker URL in the message
    // carries this domain as its embedded destination.
    var msgUrls = a.urls || [];
    for (var j = 0; j < msgUrls.length; j++) {
      var wHost = hostOfUrl(msgUrls[j]);
      if (!wHost) continue;
      var dr = dressingForHost(wHost);
      if (!dr || (dr.kind !== "wrapper" &&
                  dr.kind !== "tracker")) continue;
      var dest = embeddedUrlDestination(msgUrls[j]);
      if (dest &&
          registrableDomain(hostOfUrl(dest)) === pd.domain) {
        return "The wrapped link lands here";
      }
    }
    // The walk: the row's place in its redirect chain.
    var vr = pd.viaRedirect;
    if (vr && Array.isArray(vr.chain) && vr.chain.length > 1) {
      var chain = vr.chain;
      var tIdx = chain.indexOf(vr.targetUrl);
      var isFinal;
      if (tIdx !== -1) {
        isFinal = tIdx === chain.length - 1;
      } else {
        var lastHost = hostOfUrl(chain[chain.length - 1]);
        isFinal = !!lastHost &&
          registrableDomain(lastHost) === pd.domain;
      }
      return isFinal ? "Redirects lead here" : "Redirect hop";
    }
    return "Linked in this message";
  }

  // The redirect chain as complaint evidence lines,
  // shared by the payload builders: how this domain is
  // reached from the message's own link, defanged.
  function payloadChainLines(L, vr, indent) {
    var pad = indent || "  ";
    L.push(pad + "Reached by redirect from " +
      (vr.parentDomain || "the message's link domain") +
      " — the message's link does not point here directly. " +
      "Redirect chain" +
      (vr.checkedDate ? " (observed " + vr.checkedDate + ")"
        : "") + " (defanged):");
    (vr.chain || []).forEach(function (u) {
      L.push(pad + "  - " + defangUrl(u));
    });
  }

  // The REGISTRAR complaint for a payload domain:
  // buildRegistrarComplaint's sibling, domain-scoped.
  // Same AGE FRAMING (the 90-day line — see the note at
  // buildRegistrarComplaint), but the role is stated
  // truthfully: this domain did not SEND the message, it
  // is where the message sends its readers. Null when
  // the record publishes no registrar abuse contact.
  function buildPayloadRegistrarComplaint(a, pd) {
    if (!a || !pd || !pd.registrarInfo ||
        !pd.registrarInfo.registrarAbuse || pd.bystander ||
        pd.furnitureOnly || payloadRowStoodDown(pd)) {
      return null;
    }
    var ri = pd.registrarInfo;
    var domain = pd.domain || "unknown";
    var L = [];
    L.push("Hello Registrar Abuse Team,");
    L.push("");
    pushDoNotForward(L);
    L.push("");
    var fr = ri.registered
      ? (ri.freshness ||
         domainFreshness(ri.registered, effectiveDate(a)))
      : null;
    var oldDomain = !!(fr && fr.daysBefore > 90);
    var intro;
    if (oldDomain) {
      intro = "I am reporting fraud advertised using a " +
        "domain registered through you.";
      intro += " " + domain + " was registered on " +
        utcStamp(ri.registered);
      intro += " and the fraud message below arrived " +
        fr.daysBefore + " days later.";
      intro += " The domain is long-established and is " +
        "being used to advertise fraud; please notify " +
        "the registrant and investigate. The headers " +
        "below are the evidence.";
    } else {
      intro = "I am reporting a domain registered through " +
        "you that a fraud message uses as its destination.";
      if (ri.registered) {
        intro += " " + domain + " was registered on " +
          utcStamp(ri.registered);
        if (fr && fr.daysBefore === 0) {
          intro += " and the fraud message below arrived the same day";
        } else if (fr && fr.daysBefore === 1) {
          intro += " and the fraud message below arrived 1 day later";
        } else if (fr && fr.daysBefore > 1) {
          intro += " and the fraud message below arrived " +
            fr.daysBefore + " days later";
        }
        intro += " — the domain went from registration to " +
          "fraud almost immediately.";
      }
    }
    L.push(intro);
    L.push("");
    L.push("  Domain:         " + domain);
    if (ri.registrar) L.push("  Registrar:      " + ri.registrar);
    if (ri.registered) {
      L.push("  Registered:     " + utcStamp(ri.registered));
    }
    if (pd.url) {
      L.push("  Advertised page: " + defangUrl(pd.url));
    }
    if (pd.viaRedirect) payloadChainLines(L, pd.viaRedirect, "  ");
    L.push("  Claimed sender: " + (a.from || "unknown"));
    L.push("  Subject:        " + (a.subject || "unknown"));
    L.push("  Date received:  " + (effectiveDate(a) || "unknown"));
    complaintLinks(L, a);
    L.push("");
    complaintEvidenceTail(L, a, {});
    if (oldDomain) {
      L.push("Please investigate, notify the registrant " +
        "that their domain is being used in a fraud " +
        "operation, and take appropriate action. Thank you.");
    } else {
      L.push("Spam used as a delivery mechanism for fraud " +
        "and phishing is DNS Abuse under ICANN's " +
        "definition, and this domain is fraud " +
        "infrastructure, not a legitimate registration. " +
        "Please investigate and suspend the domain. " +
        "Thank you.");
    }
    L.push("");
    L.push("@SeraphSheriff");
    return {
      to: ri.registrarAbuse,
      subject: "DNS abuse report — " + domain +
        (oldDomain ? "" : " (fraud infrastructure)"),
      body: L.join("\n")
    };
  }

  // The payload registrar FORM kit's evidence block:
  // buildRegistrarFormEvidence's sibling, domain-scoped
  // and payload-truthful (the message ADVERTISES this
  // domain; it did not send from it). Same AGE FRAMING.
  // Null when there is no registrar record.
  function buildPayloadRegistrarFormEvidence(a, pd, opts) {
    opts = opts || {};
    var headerCap = opts.headerCap != null ? opts.headerCap : 8000;
    if (!a || !pd || !pd.registrarInfo) return null;
    if (pd.furnitureOnly) return null;
    if (payloadRowStoodDown(pd)) return null;
    var ri = pd.registrarInfo;
    var domain = pd.domain || "unknown";
    var L = [];
    var fr = ri.registered
      ? (ri.freshness ||
         domainFreshness(ri.registered, effectiveDate(a)))
      : null;
    var oldDomain = !!(fr && fr.daysBefore > 90);
    var intro;
    if (oldDomain) {
      intro = "I am reporting fraud advertised using a " +
        "domain registered through you.";
      intro += " " + domain + " was registered on " +
        utcStamp(ri.registered) +
        " and the fraud message below arrived " +
        fr.daysBefore + " days later.";
      intro += " The domain is long-established and is " +
        "being used to advertise fraud; please notify " +
        "the registrant and investigate. The headers " +
        "below are the evidence.";
      L.push(intro + " The message advertising this " +
        "domain is detailed below. Please investigate, " +
        "notify the registrant that their domain is being " +
        "used in a fraud operation, and take appropriate " +
        "action.");
    } else {
      intro = "I am reporting a domain registered through " +
        "you that a fraud message uses as its destination.";
      if (ri.registered) {
        intro += " " + domain + " was registered on " +
          utcStamp(ri.registered) + ".";
      }
      L.push(intro + " The message advertising this " +
        "domain is detailed below; please investigate " +
        "and suspend the domain.");
    }
    L.push("");
    L.push("Domain: " + domain);
    if (ri.registrar) L.push("Registrar: " + ri.registrar);
    if (ri.registered) {
      L.push("Registered: " + utcStamp(ri.registered));
    }
    if (pd.url) L.push("Advertised page: " + pd.url);
    if (pd.viaRedirect) payloadChainLines(L, pd.viaRedirect, "");
    L.push("From: " + (a.from || "unknown"));
    L.push("Subject: " + (a.subject || "unknown"));
    L.push("Date/time received (UTC): " + utcStamp(effectiveDate(a)));
    if (a.ip) L.push("Sending IP: " + a.ip);
    if (a.ingressReceived) L.push("Received: " + ingressLine(a));
    if (a.urls && a.urls.length) {
      L.push("Links in message (defanged — read hxxps as https and [.] as .):");
      a.urls.slice(0, 10).forEach(function (u) { L.push("  - " + defangUrl(u)); });
    }
    L.push("");
    if (a.fullHeaders) {
      var th = evidenceHeaders(a);
      var fh = th.text;
      var truncated = fh.length > headerCap;
      if (truncated) fh = fh.slice(0, headerCap);
      L.push("Full headers (plain text, as received):");
      fh.split("\n").forEach(function (ln) { L.push(ln); });
      if (th.stripped) L.push("[ARC/DKIM signature blocks omitted — routing and authentication headers are complete]");
      if (truncated) L.push("[headers truncated at " + headerCap + " characters]");
    if (th.masked) L.push("[" + MASK_DISCLOSURE_LINE + "]");
    } else if (a.ingressReceived) {
      L.push("Key headers as evidence:");
      L.push("  Message-ID: " + (a.messageId || "unknown"));
      L.push("  Received: " + ingressLine(a));
    }
    return L.join("\n");
  }

  // The payload registrar kit's SHORT evidence, for the
  // form lanes whose description field caps its length:
  // buildRegistrarShortEvidence's sibling — same facts,
  // same AGE FRAMING, compressed against the lane's cap,
  // with the advertised link in real form (it goes to an
  // abuse desk) and the redirect chain named when this
  // domain hides behind one. Null when the registrar has
  // no form lane.
  function buildPayloadRegistrarShortEvidence(a, pd, opts) {
    opts = opts || {};
    if (!a || !pd || !pd.registrarInfo) return null;
    if (pd.furnitureOnly) return null;
    if (payloadRowStoodDown(pd)) return null;
    var lane = pd.registrarFormLane ||
      registrarFormLaneFor(pd.registrarInfo);
    if (!lane) return null;
    var cap = opts.cap != null ? opts.cap : lane.descriptionCap;
    if (cap == null) cap = 1000;
    var ri = pd.registrarInfo;
    var domain = pd.domain || "unknown";
    var fr = ri.registered
      ? (ri.freshness ||
         domainFreshness(ri.registered, effectiveDate(a)))
      : null;
    var oldDomain = !!(fr && fr.daysBefore > 90);
    var intro;
    if (oldDomain) {
      intro = "I am reporting fraud advertised using a " +
        "domain registered through you.";
      intro += " " + domain + " was registered on " +
        utcStamp(ri.registered) +
        " and the fraud message below arrived " +
        fr.daysBefore + " days later.";
      intro += " The domain is long-established and is " +
        "being used to advertise fraud.";
      intro += " Please investigate, notify the " +
        "registrant that their domain is being used in a " +
        "fraud operation, and take appropriate action.";
    } else {
      intro = "I am reporting a domain registered through " +
        "you that a fraud message uses as its destination.";
      if (ri.registered) {
        intro += " " + domain + " was registered on " +
          utcStamp(ri.registered) + ".";
      }
      intro += " The message advertising this domain is " +
        "detailed below; please investigate and suspend " +
        "the domain.";
    }
    var closing = lane.shortClosing ||
      "The full message headers are in the " +
      "screenshot attached to this report.";
    var curSubject = a.subject ? String(a.subject) : "unknown";
    var curLink = pd.url || null;
    function assemble() {
      var L = [intro, ""];
      L.push("Domain: " + domain);
      if (ri.registrar) L.push("Registrar: " + ri.registrar);
      if (ri.registered) {
        L.push("Registered: " + utcStamp(ri.registered));
      }
      L.push("From: " + (a.from || "unknown"));
      if (curSubject != null) L.push("Subject: " + curSubject);
      if (a.ip) {
        var ipLine = "Sending IP: " + a.ip;
        var spf = a.authResults && a.authResults.spf;
        if (spf) ipLine += " (SPF " + spf + ")";
        L.push(ipLine);
      }
      if (curLink) L.push("Link: " + curLink);
      if (pd.viaRedirect) {
        L.push("Reached by redirect from " +
          (pd.viaRedirect.parentDomain || "the message's link") +
          ": " + (pd.viaRedirect.sourceUrl || "") +
          " -> " + (pd.viaRedirect.targetUrl || curLink || ""));
      }
      L.push("");
      L.push(closing);
      return L.join("\n");
    }
    var out = assemble();
    if (out.length > cap && curSubject) {
      var over = out.length - cap;
      curSubject = curSubject.length > over + 1
        ? curSubject.slice(0, curSubject.length - over - 1) +
          "\u2026"
        : null;
      out = assemble();
    }
    if (out.length > cap && curLink) {
      var over2 = out.length - cap;
      if (curLink.length > over2 + 1) {
        curLink = curLink.slice(0, curLink.length - over2 - 1) +
          "\u2026";
      } else {
        var hm = curLink.match(/^https?:\/\/[^/?#]+/i);
        curLink = hm ? hm[0] : null;
      }
      out = assemble();
    }
    if (out.length > cap) out = out.slice(0, cap);
    return out;
  }

  // --- Repeat-offender memory -------------------------------
  // A sighting is one small record in the extension's own
  // local storage (content.js owns the storage calls; these
  // are the pure shapes): { ip, domain, ts, desk, action,
  // msg }. "analyzed" sightings mark a panel analysis; every
  // other action is a launched report lane. The repeat note
  // and the complaint section count REPORTS only — opening
  // a panel was never a report, and the panel copy says
  // "report". v1.0.73: the record also carries `msg`, the
  // message key of the message the lane was launched on —
  // matchReports counts DISTINCT reports (one per message),
  // not lane launches: working one message through five
  // lanes is one report of its sender, not five. Records
  // written before v1.0.73 have no `msg`; they fall back to
  // one count per calendar day in matchReports.
  var SIGHTINGS_CAP = 500;

  function cleanSighting(s) {
    if (!s || typeof s !== "object") return null;
    var ts = typeof s.ts === "number" ? s.ts : 0;
    if (!(ts > 0)) return null;
    return {
      ip: String(s.ip || ""),
      domain: String(s.domain || "").toLowerCase(),
      ts: ts,
      desk: String(s.desk || ""),
      action: String(s.action || ""),
      msg: String(s.msg || "")
    };
  }

  // Oldest-first valid list, capped. When the cap bites,
  // "analyzed" sightings drop before reports — the reports
  // are the memory that matters.
  function pruneSightings(list, cap) {
    var max = (typeof cap === "number" && cap > 0) ? cap : SIGHTINGS_CAP;
    var valid = [];
    (Array.isArray(list) ? list : []).forEach(function (s) {
      var c = cleanSighting(s);
      if (c) valid.push(c);
    });
    valid.sort(function (x, y) { return x.ts - y.ts; });
    if (valid.length <= max) return valid;
    var reports = valid.filter(function (s) {
      return s.action !== "analyzed";
    });
    var analyzed = valid.filter(function (s) {
      return s.action === "analyzed";
    });
    var kept = reports.concat(analyzed.slice(
      Math.max(0, analyzed.length - (max - reports.length))));
    kept.sort(function (x, y) { return x.ts - y.ts; });
    return kept.slice(kept.length - max);
  }

  // Prior REPORTS of this sender: the origin IP is the strong
  // key (infrastructure moves slowly; domains are disposable),
  // the From domain the fallback. Returns { count, lastTs,
  // dates, matchedBy } with dates ascending, or null when
  // there is no prior report — the panel treats null as
  // "first sighting" and shows no repeat note.
  //
  // v1.0.73 (queued-repeat-counter-lane-launches.md): count
  // is DISTINCT reports, not lane launches. Sightings carry
  // the message key (`msg`) of the message each lane was
  // launched on, so the several lanes worked on ONE message
  // collapse into the single report they are. Records from
  // before the key existed carry no `msg`; those collapse
  // per calendar day instead — one morning's five-lane
  // session on one message still reads as one report, never
  // five. `dates` holds one date per distinct report (its
  // earliest sighting); `lastTs` is the newest sighting of
  // any of them.
  function matchReports(list, ip, domain) {
    var reports = pruneSightings(list, Number.MAX_SAFE_INTEGER)
      .filter(function (s) { return s.action !== "analyzed"; });
    var dom = String(domain || "").toLowerCase();
    var byIp = ip ? reports.filter(function (s) {
      return s.ip && s.ip === ip;
    }) : [];
    var chosen = byIp, by = byIp.length ? "ip" : null;
    if (!chosen.length && dom) {
      chosen = reports.filter(function (s) {
        return s.domain && s.domain === dom;
      });
      by = chosen.length ? "domain" : null;
    }
    if (!chosen.length) return null;
    var groups = {};
    chosen.forEach(function (s) {
      var key;
      if (s.msg) {
        key = "m|" + s.msg;
      } else {
        var d = new Date(s.ts);
        key = "d|" + d.getFullYear() + "-" + d.getMonth() +
          "-" + d.getDate();
      }
      if (groups[key] == null || s.ts < groups[key]) {
        groups[key] = s.ts;
      }
    });
    var dates = Object.keys(groups).map(function (k) {
      return groups[k];
    }).sort(function (x, y) { return x - y; });
    return {
      count: dates.length,
      lastTs: chosen[chosen.length - 1].ts,
      dates: dates,
      matchedBy: by
    };
  }

  var MONTHS_SHORT = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

  // "Nov 2, 2026" — local time, the form Michael's panel copy
  // takes ("Your last report of this sender was on <date>.").
  function formatReportDate(ts) {
    if (typeof ts !== "number" || !(ts > 0)) return "";
    var d = new Date(ts);
    if (isNaN(d.getTime())) return "";
    return MONTHS_SHORT[d.getMonth()] + " " + d.getDate() +
      ", " + d.getFullYear();
  }

  function ordinal(n) {
    var m10 = n % 10, m100 = n % 100;
    if (m10 === 1 && m100 !== 11) return n + "st";
    if (m10 === 2 && m100 !== 12) return n + "nd";
    if (m10 === 3 && m100 !== 13) return n + "rd";
    return n + "th";
  }

  // The panel's repeat note — worded to encourage, never to
  // discourage (Michael's call): it leads with his anchor
  // sentence, then the encouragement grows with the count,
  // because each repeat genuinely is worth more (repeat after
  // notice is the escalation argument). NEVER "still sending"
  // framing — that reads as "your report failed".
  function repeatPanelNote(match) {
    if (!match || !match.count) return null;
    var out = "Your last report of this sender was on " +
      formatReportDate(match.lastTs) + ".";
    if (match.count === 1) {
      out += " This is your 2nd report of this sender — a " +
        "repeat sighting strengthens your complaint, and the " +
        "new report will note the earlier one.";
    } else {
      out += " This is your " + ordinal(match.count + 1) +
        " report of this sender — it has kept abusing after " +
        match.count + " earlier reports, and the new report " +
        "will put that pattern on the record.";
    }
    return out;
  }

  // The prior-report section a complaint gains on a repeat.
  // Desk-neutral ("this sender", never "your network" — the
  // earlier reports may have gone to a different desk of the
  // same operation) and scaling the same way the panel note
  // does: one prior report is a fact; several are a pattern
  // the desk is asked to treat as persistent abuse.
  function priorReportSection(match) {
    if (!match || !match.count) return "";
    var dates = (match.dates || []).map(formatReportDate)
      .filter(function (d) { return !!d; });
    if (match.count === 1) {
      return "Prior report: I have reported this sender " +
        "before, on " + (dates[0] || "an earlier date") +
        ". The abuse has continued since that report.";
    }
    var shown = dates.slice(0, 5);
    var list = shown.join(", ");
    if (dates.length > shown.length) {
      list += ", and " + (dates.length - shown.length) + " more";
    }
    return "Prior reports: I have reported this sender " +
      match.count + " times before — on " + list + ". The " +
      "abuse has continued after repeated notice. This is " +
      "report number " + (match.count + 1) + "; please treat " +
      "this sender as a persistent abuse pattern, not a first " +
      "offense.";
  }

  // --- Three-way classification ------------------------------
  // (a) "fraud" — phishing/fraud signals: report lanes lead,
  //     and the APWG + CISA forward is offered ONLY here (a
  //     plain sales pitch is not phishing, and those desks'
  //     intake is phishing — the Stoltz pitch correctly fails
  //     this gate; the Capital One phish clears it).
  // (b) "uce" — throwaway unsolicited commercial mail: the
  //     mail-host complaint and the FTC lane lead.
  // (c) "legit" — a real company, merely unwanted: auth all
  //     passing, a live website, not one red flag. The
  //     existing "Not Spam but still unwanted" PID lane is
  //     presented as the primary action — the only lane with
  //     legal teeth for that bucket.
  // gate: { senderSite, linkSite } site verdicts from
  // classifySiteProbe ("live" | "parked" | "nosite" |
  // "unknown" | null when not probed).
  function classifyBucket(a, gate) {
    if (!a) return "uce";
    gate = gate || {};
    var flags = a.flags || [];
    function hasFlag(sub) {
      return flags.some(function (f) {
        return String(f).indexOf(sub) !== -1;
      });
    }
    var linkMismatch = hasFlag(
      "links go somewhere completely different");
    var phishy = hasFlag("phishing phrase") ||
      hasFlag("gift-card mention") || hasFlag("mass-sent phish kit") ||
      hasFlag("account is 'suspended'");
    var auth = a.authResults || {};
    var anyMissing = ["spf", "dkim", "dmarc"].some(function (k) {
      return auth[k] === "none" || auth[k] === null ||
        typeof auth[k] === "undefined";
    });
    // Fraud needs a lure signal of its own: phishing content,
    // or links that leave the sender's domain WHILE the
    // message carries no working authentication (the Capital
    // One shape: brand name, unrelated sender domain, every
    // mechanism missing, button pointing at a third domain).
    // A live off-domain link by itself is NOT enough — a
    // throwaway sales pitch links to its landing page too,
    // and calling that fraud would offer the phishing desks'
    // forward on ordinary junk (the Stoltz shape).
    var fraud = phishy || (linkMismatch && anyMissing);
    if (fraud) return "fraud";
    if (a.authAllPass && !a.msAccountReport && !a.skipComplaint &&
        gate.senderSite === "live" && flags.length === 0) {
      return "legit";
    }
    return "uce";
  }

  // Google Safe Browsing reports a URL — the lane is offered
  // when the message's primary link is a LIVE page. A link
  // whose host has no live website gives the form nothing to
  // act on, and a message with no link at all likewise. An
  // UNPROBED or uncertain link keeps the lane (the panel
  // asserts nothing on uncertainty, as everywhere here).
  function sbLaneVisible(a, gate) {
    if (!a || !a.urls || !a.urls.length) return false;
    gate = gate || {};
    if (gate.linkSite === "live") return true;
    if (gate.linkSite === "nosite" || gate.linkSite === "parked") {
      return false;
    }
    return true;
  }

  // v1.0.72: the send-as hint (queued-send-as-hint.md,
  // Michael's call Nov 8 2026 — he widened the trigger
  // himself in the asking). A fresh compose opened by the
  // panel defaults its From to the account's DEFAULT
  // identity, but plenty of users read mail addressed to
  // another identity inside the same account — a fetched
  // custom domain (his mjf@colorami.com, pulled into Thunderbird
  // from his own server) or a second mailbox-provider address. The
  // complaint then leaves from the wrong address unless the
  // user notices and switches it in the compose's From
  // dropdown, as he had to by hand on the vitluma.fun
  // registrar complaint. The panel never switches the
  // identity itself — it REMINDS, in every lane that opens
  // a Thunderbird compose.
  //
  // sendAsHintFor(recipient, accountEmail) returns the
  // recipient address to name in the hint, or null for no
  // hint. The comparison is the widened trigger: whenever
  // the address the spam was sent to differs from the
  // signed-in account's own address, whatever either
  // domain is. When the account address could not be read
  // from the page (content.js passes ""), fall back to the
  // custom-domain rule — a non-mailbox-provider recipient fires (the
  // fetched-domain case always works), a recipient at a big mailbox
  // provider stays silent rather than guessing (it may
  // well BE the account's own address).
  function sendAsHintFor(recipient, accountEmail) {
    var rcpt = String(recipient || "").trim();
    if (!rcpt || rcpt.indexOf("@") === -1) return null;
    var acct = String(accountEmail || "").trim();
    if (acct && acct.indexOf("@") !== -1) {
      return rcpt.toLowerCase() === acct.toLowerCase() ? null : rcpt;
    }
    var dom = rcpt.slice(rcpt.lastIndexOf("@") + 1).toLowerCase();
    if (dom === "gmail.com" || dom === "googlemail.com") return null;
    return rcpt;
  }

  // The hint line itself, naming the recipient address from
  // the headers — never a hardcoded one. `what` is the thing
  // being opened ("complaint" in the report lanes, "letter"
  // in the PID lane, whose send is a demand letter).
  function sendAsHintText(recipient, what) {
    return "This spam was addressed to " + recipient + ". " +
      "If the " + (what || "complaint") + " opens under a " +
      "different From address, use the From dropdown in " +
      "the compose and send it as " + recipient + ".";
  }

  // v1.0.72: the own-forward catch (queued-own-forward-
  // catch.md, Michael's find Nov 8 2026; Oct 28 precedent).
  // Clicking the shield on the user's OWN forward of a spam
  // message — the APWG + CISA forward, looped back into his
  // Spam folder — fails the header fetch with the exhausted
  // signature ("download had no headers… try 2: HTTP 404;
  // try 3: HTTP 404"), because a forward does not carry the
  // original's headers in a form Thunderbird can recover. The
  // panel's "Something broke" reads like an addon bug;
  // nothing is broken, and the user needs the ORIGINAL.
  //
  // ownForwardVerdict(signals) is the pure detector over
  // what the panel can see on the page (content.js gathers
  // them): the thread subject, the anchored message's
  // visible sender address and display name, its
  // recipients, its body text, and the signed-in account's
  // address and holder name. It fires when the sender IS
  // the account's own identity — that alone settles it.
  // Short of that, it fires when the body carries a
  // "Forwarded message" block AND at least two of these
  // corroborate: the subject begins Fwd:/FW:; the sender's
  // display name equals the account holder's name; the
  // recipients are the APWG + CISA desk pair
  // (reportphishing@apwg.org + contact@cisa.dhs.gov — the
  // pair this addon's own forward lane addresses); the
  // sender is the account (already a lone fire above, so
  // it counts here only for symmetry with the rule).
  //
  // Why two-of: the first build required subjectFwd AND
  // block whenever the sender was a send-as identity, on
  // the strength of ONE field specimen (Nov 8, 5:09 PM —
  // subject "Fwd: [Black Friday 2026 Deals]…", so the
  // subject and the block WERE both there). The second
  // specimen that same evening (5:43 PM, the rjfzzo bag
  // forward) had NO Fwd: prefix — subject "[Black Friday
  // 2026] Vintage Style. Leather Travel Bag…" — and the
  // catch missed it in the field. Its block, its sender
  // name (the account holder's own), and its desk-pair
  // recipients were all there to see. A single
  // corroborator never fires the block path: someone
  // else's forward TO the user carries a block and often
  // a Fwd: subject, but not the holder's name, the desk
  // pair, or the account identity. The catch itself is
  // additionally gated in content.js on the
  // exhausted-headers error, so a normal message with a
  // genuine failure keeps "Something broke".
  var OWN_FORWARD_EXPLANATION = "This is your own forward " +
    "of a spam message, not the original. Thunderbird can't recover " +
    "the original's headers from a forward, so there's " +
    "nothing to trace here. Open the original message and " +
    "click the shield there.";
  function ownForwardVerdict(signals) {
    var s = signals || {};
    var subjectFwd = /^\s*(fwd|fw)\s*:/i
      .test(String(s.subject || ""));
    var block = /forwarded message/i
      .test(String(s.bodyText || ""));
    var sender = String(s.senderEmail || "").trim().toLowerCase();
    var acct = String(s.accountEmail || "").trim().toLowerCase();
    var ownSender = !!sender && !!acct && sender === acct;
    if (ownSender) return true;
    if (!block) return false;
    // The block path (see the note above): at least two
    // corroborators. Names compare exactly after case and
    // whitespace normalization — a first name alone, or
    // any partial match, never counts.
    function normName(v) {
      return String(v || "").trim()
        .replace(/\s+/g, " ").toLowerCase();
    }
    var sName = normName(s.senderName);
    var aName = normName(s.accountName);
    var nameMatch = !!sName && !!aName && sName === aName;
    var rcpts = s.recipientEmails || [];
    var deskSeen = {};
    for (var i = 0; i < rcpts.length; i++) {
      deskSeen[String(rcpts[i] || "").trim()
        .toLowerCase()] = true;
    }
    var deskPair = !!deskSeen["reportphishing@apwg.org"] &&
      !!deskSeen["contact@cisa.dhs.gov"];
    var corroborators = (subjectFwd ? 1 : 0) +
      (nameMatch ? 1 : 0) + (deskPair ? 1 : 0) +
      (ownSender ? 1 : 0);
    return corroborators >= 2;
  }

  var api = {
    setNetLookupsAllowed: function (v) { netLookupsAllowed = !!v; },
    setMaskRecipientPref: function (v) {
      maskRecipientPref = v !== false;
    },
    netLookupsAllowed: function () { return netLookupsAllowed; },
    parseHeaders: parseHeaders, originIp: originIp, isPrivateIp: isPrivateIp,
    analyze: analyze, investigate: investigate, buildComplaint: buildComplaint,
    buildFormEvidence: buildFormEvidence,
    buildFormFieldEvidence: buildFormFieldEvidence,
    displayHost: displayHost,
    trimHeaders: trimHeaders, fitForCompose: fitForCompose,
    maskRecipientHeaders: maskRecipientHeaders,
    maskRecipientSample: maskRecipientSample,
    MASKED_RECIPIENT: MASKED_RECIPIENT,
    MASK_DISCLOSURE_LINE: MASK_DISCLOSURE_LINE,
    DO_NOT_FORWARD_NOTICE: DO_NOT_FORWARD_NOTICE,
    composeUrl: composeUrl, COMPOSE_URL_BUDGET: COMPOSE_URL_BUDGET,
    defangUrl: defangUrl, defangText: defangText,
    extractAbuse: extractAbuse, extractOrg: extractOrg, whitelisted: whitelisted,
    providerAdvice: providerAdvice, hyperscalerOf: hyperscalerOf,
    parseAuthResults: parseAuthResults, authAllPass: authAllPass,
    isMicrosoftProtectionHost: isMicrosoftProtectionHost,
    buildMsAccountReport: buildMsAccountReport,
    buildMicrosoftAccountReport: buildMsAccountReport,
    isMsAccountCase: isMsAccountCase, senderEmail: senderEmail,
    MS_PHISH_DESK: MS_PHISH_DESK, msDetailsNote: msDetailsNote,
    domainNoWebsite: domainNoWebsite,
    redFlags: redFlags, RDAP_BASES: RDAP_BASES,
    isAssetUrl: isAssetUrl, leadWithPages: leadWithPages,
    normalizeUrl: normalizeUrl, extractUrls: extractUrls,
    stripFurnitureContexts: stripFurnitureContexts,
    extractAnchorUrls: extractAnchorUrls,
    furnitureOnlyUrls: furnitureOnlyUrls,
    isFurnitureUrl: isFurnitureUrl,
    fitGivenComplaint: fitGivenComplaint,
    pickAFromAnswers: pickAFromAnswers,
    websiteIpFor: websiteIpFor, websiteHostFor: websiteHostFor,
    websiteFormLane: websiteFormLane,
    fetchDomainRdap: fetchDomainRdap,
    parseDomainRdap: parseDomainRdap,
    domainFreshness: domainFreshness,
    effectiveDate: effectiveDate,
    buildHostingComplaint: buildHostingComplaint,
    buildRegistrarComplaint: buildRegistrarComplaint,
    isAccountProviderCase: isAccountProviderCase,
    buildAccountComplaint: buildAccountComplaint,
    accountProviderTrace: accountProviderTrace,
    accountPairRoleLines: accountPairRoleLines,
    ACCOUNT_PROVIDER_DESKS: ACCOUNT_PROVIDER_DESKS,
    replyToSpoofOf: replyToSpoofOf,
    replyToSpoofFlag: replyToSpoofFlag,
    replyToSpoofLine: replyToSpoofLine,
    china12321Case: china12321Case,
    build12321Complaint: build12321Complaint,
    chinaRegistrarByIanaId: chinaRegistrarByIanaId,
    IANA_CN_REGISTRAR_IDS: IANA_CN_REGISTRAR_IDS,
    CHINA12321_DESK: CHINA12321_DESK,
    icannRegistrarKey: icannRegistrarKey,
    icannEscalationTrigger: icannEscalationTrigger,
    buildIcannDomainCsv: buildIcannDomainCsv,
    buildIcannEvidence: buildIcannEvidence,
    buildHostingFormEvidence: buildHostingFormEvidence,
    traceSenderDomain: traceSenderDomain,
    detectSextortion: detectSextortion,
    mxHostDomains: mxHostDomains,
    registrableDomain: registrableDomain,
    fromDomainSpoofed: fromDomainSpoofed,
    fromOwnDomain: fromOwnDomain,
    websiteCheckReceipt: websiteCheckReceipt,
    provenanceFails: provenanceFails,
    senderDomainBystander: senderDomainBystander,
    payloadDomainBystander: payloadDomainBystander,
    stripBinaryMimeParts: stripBinaryMimeParts,
    abuseEmailOf: abuseEmailOf,
    isRegistryArtifactEmail: isRegistryArtifactEmail,
    fromAddressSpoofed: fromAddressSpoofed,
    OWN_FORWARD_BANNER: "This is your own forward of a spam " +
      "message, not the original \u2014 open the original to " +
      "work from its headers.",
    dkimAlignedPass: dkimAlignedPass,
    SPOOF_DOMAIN_EXPLANATION: SPOOF_DOMAIN_EXPLANATION,
    registrarFormLane: registrarFormLane,
    buildRegistrarFormEvidence: buildRegistrarFormEvidence,
    buildRegistrarShortEvidence: buildRegistrarShortEvidence,
    NO_SITE_EXPLANATION: NO_SITE_EXPLANATION,
    HOST_HIDDEN_EXPLANATION: HOST_HIDDEN_EXPLANATION,
    isParkedPage: isParkedPage, classifySiteProbe: classifySiteProbe,
    isFrontDoorIp: isFrontDoorIp, pickOriginIp: pickOriginIp,
    isCloudflareIp: isCloudflareIp,
    cloudflareVerdictFromAnswers: cloudflareVerdictFromAnswers,
    cloudflareFrontedFor: cloudflareFrontedFor,
    cloudflareViaFor: cloudflareViaFor,
    websiteHostForIp: websiteHostForIp,
    authSummaryLine: authSummaryLine,
    primaryLink: primaryLink, hostOfUrl: hostOfUrl,
    primaryLinkDomain: primaryLinkDomain,
    buildLinkComplaint: buildLinkComplaint,
    buildLinkFormEvidence: buildLinkFormEvidence,
    buildLinkComplaintFor: buildLinkComplaintFor,
    buildLinkFormEvidenceFor: buildLinkFormEvidenceFor,
    registrarFormLaneFor: registrarFormLaneFor,
    PAYLOAD_DOMAIN_CAP: PAYLOAD_DOMAIN_CAP,
    senderRegistrableDomain: senderRegistrableDomain,
    payloadDomainList: payloadDomainList,
    buildPayloadRegistrarComplaint: buildPayloadRegistrarComplaint,
    buildPayloadRegistrarFormEvidence:
      buildPayloadRegistrarFormEvidence,
    buildPayloadRegistrarShortEvidence:
      buildPayloadRegistrarShortEvidence,
    buildPayloadHostComplaint: buildPayloadHostComplaint,
    buildPayloadHostFormEvidence: buildPayloadHostFormEvidence,
    buildPayloadCloudflareEvidence: buildPayloadCloudflareEvidence,
    buildLinkCloudflareEvidence: buildLinkCloudflareEvidence,
    buildPayloadNetcraftEvidence: buildPayloadNetcraftEvidence,
    senderAuthMissing: senderAuthMissing,
    parseAuthRecords: parseAuthRecords,
    domainAuthRecords: domainAuthRecords,
    spoofNoticeApplies: spoofNoticeApplies,
    spoofNoticePlan: spoofNoticePlan,
    buildSpoofNotice: buildSpoofNotice,
    whoisInaccuracyFindings: whoisInaccuracyFindings,
    buildWhoisInaccuracyFacts: buildWhoisInaccuracyFacts,
    findIpfsUrl: findIpfsUrl,
    netcraftGateVerdict: netcraftGateVerdict,
    PLATFORM_HOSTS: PLATFORM_HOSTS,
    platformForHost: platformForHost,
    brandTrackerForUrls: brandTrackerForUrls,
    dressingForUrls: dressingForUrls,
    isWhatsAppHost: isWhatsAppHost,
    isPopularHost: isPopularHost,
    popularStandDownForHost: popularStandDownForHost,
    WHATSAPP_STANDDOWN_NOTE: WHATSAPP_STANDDOWN_NOTE,
    payloadDomainRole: payloadDomainRole,
    platformResourceName: platformResourceName,
    buildPayloadPlatformEvidence: buildPayloadPlatformEvidence,
    buildPayloadPlatformComplaint: buildPayloadPlatformComplaint,
    tracePayloadDomain: tracePayloadDomain,
    tracePayloadDomains: tracePayloadDomains,
    isBenignRedirectDomain: isBenignRedirectDomain,
    collectRedirectDomains: collectRedirectDomains,
    traceRedirectDomains: traceRedirectDomains,
    redirectStandDowns: redirectStandDowns,
    applyRedirectStandDown: applyRedirectStandDown,
    SIGHTINGS_CAP: SIGHTINGS_CAP,
    pruneSightings: pruneSightings, matchReports: matchReports,
    formatReportDate: formatReportDate, ordinal: ordinal,
    repeatPanelNote: repeatPanelNote,
    priorReportSection: priorReportSection,
    classifyBucket: classifyBucket, sbLaneVisible: sbLaneVisible,
    recipientOf: recipientOf,
    sendAsHintFor: sendAsHintFor, sendAsHintText: sendAsHintText,
    PASTE_NOTE: PASTE_NOTE,
    ownForwardVerdict: ownForwardVerdict,
    OWN_FORWARD_EXPLANATION: OWN_FORWARD_EXPLANATION
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api; // Node (tests)
  } else {
    window.SpamAvenger = api; // browser
  }
})();
