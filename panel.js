/* Spam Avenger for Thunderbird — results panel.
 * Runs the analysis on the selected message and renders the results panel.
 * Everything runs locally in your browser. The only network calls are
 * RDAP + reverse-DNS lookups of the SPAMMER's IP.
 *
 * Note: this file deliberately never uses innerHTML. All dynamic text
 * goes through textContent, so there is no HTML-injection surface.
 */
(function () {
  "use strict";

  // v1.0.32: read the version from the manifest so error messages
  // always tag the build that's actually running. The old hardcoded
  // "1.0.25" string survived five releases and made a real error
  // report look like it came from an ancient build.
  var SF_VERSION = (function () {
    try {
      if (typeof chrome !== "undefined" && chrome.runtime &&
          chrome.runtime.getManifest) {
        return chrome.runtime.getManifest().version || "unknown";
      }
    } catch (e) {}
    return "unknown";
  })();
  // ATN fix (v1.0.93): network lookups (RDAP, DNS, and
  // visits to the sender/link sites) are OFF until the
  // user opts in from the panel. The bootstrap reads the
  // "saNetLookups" pref from storage.local into this flag
  // and hands it to both libs' setNetLookupsAllowed
  // setters before investigate() runs; runLaneGating and
  // the site probe below read the same flag, so nothing
  // leaves the machine on analyze without consent.
  var sfNetLookupsAllowed = false;
  // Reporter masking (v1.0.97, the Gmail build's RC06):
  // the "saMaskRecipient" pref (default ON) rides the
  // same storage plumbing as saNetLookups; the bootstrap
  // hands it to the lib's setMaskRecipientPref setter
  // before investigate() runs, and the toggle at the
  // head of the stack re-reads the message when flipped
  // (the net-lookups toggle's own pattern).
  var sfMaskRecipient = true;
  function saSetMaskRecipientPref(v) {
    try {
      var api = (typeof browser !== "undefined" && browser.storage)
        ? browser : chrome;
      var r = api.storage.local.set({ saMaskRecipient: !!v });
      if (r && typeof r.catch === "function") r.catch(function () {});
    } catch (e) {}
  }
  function saSetNetLookupsPref(v) {
    try {
      var api = (typeof browser !== "undefined" && browser.storage)
        ? browser : chrome;
      var r = api.storage.local.set({ saNetLookups: !!v });
      if (r && typeof r.catch === "function") r.catch(function () {});
    } catch (e) {}
  }
  // v1.0.98 parity fix (Michael's live test, Dec 21
  // 2026): the redirect walk and the site probes fetch
  // the message's own link hosts, which this manifest
  // covers only through the OPTIONAL <all_urls>
  // permission — declared since v1.0.91 and, until now,
  // never requested anywhere in the code. Without the
  // grant the background fetch is CORS-blocked (the
  // tinyurl.com 308 answers Access-Control-Allow-Origin:
  // https://tinyurl.com and nothing else), the walk
  // recorded no hop, and the destination behind the
  // redirect never rendered: Michael's panel aimed the
  // registrar lane at tinyurl.com's registrar (Tucows)
  // where Gmail — whose manifest declares all-websites
  // and whose gate requests it in one click — showed
  // the destination's lanes. The lookups opt-in is the
  // consent (his Dec 21 ruling); these helpers make the
  // opt-in actually ask for the access it consents to,
  // and the gate below covers lookups already on with
  // the grant missing. No permissions API (the test
  // harness) reads as granted, so nothing changes
  // there.
  function saPermissionsApi() {
    var api = null;
    try {
      api = (typeof browser !== "undefined" && browser.permissions)
        ? browser
        : (typeof chrome !== "undefined" ? chrome : null);
    } catch (e) {}
    return (api && api.permissions && api.permissions.request)
      ? api.permissions : null;
  }
  function saAllUrlsGranted(cb) {
    var perms = saPermissionsApi();
    if (!perms || !perms.contains) { cb(true); return; }
    var done = false;
    function finish(v) {
      if (done) return;
      done = true;
      cb(!!v);
    }
    try {
      var r = perms.contains({ origins: ["<all_urls>"] },
        function (v) { finish(v); });
      if (r && typeof r.then === "function") {
        r.then(finish, function () { finish(false); });
      }
    } catch (e) { finish(false); }
  }
  function saRequestAllUrls(cb) {
    var perms = saPermissionsApi();
    if (!perms) { cb(true); return; }
    var done = false;
    function finish(v) {
      if (done) return;
      done = true;
      cb(!!v);
    }
    try {
      var r = perms.request({ origins: ["<all_urls>"] },
        function (v) { finish(v); });
      if (r && typeof r.then === "function") {
        r.then(finish, function () { finish(false); });
      }
    } catch (e) { finish(false); }
  }
  var BTN_ID = "spam-avenger-btn";
  var PANEL_ID = "spam-avenger-panel";

  // Build label (Michael's rule, Nov 25 2026): while a
  // build is a release candidate under test, this constant
  // carries its RC tag and the panel's red header bar shows
  // it next to the name — "Spam Avenger · RC05 (1.0.94)" —
  // so a live test can be verified as running the intended
  // build. (The RC03 Cloudflare-lane test could not be
  // verified either way: the panel said nothing about
  // which build was loaded, so a missing lane was
  // indistinguishable from an older build still running.)
  // THE PACKAGING STEP SETS THIS ONE CONSTANT per package:
  // an RC build carries its tag ("RC05"), a published
  // build carries "" and the header shows just the name
  // and version. The version beside it is SF_VERSION —
  // read from the manifest at runtime, never hardcoded,
  // so the two can never disagree about the build number.
  var SA_BUILD_LABEL = "";

  // The header's full text, composed from the build
  // label and the running version (v1.0.94, the queued
  // version feature — queued-version-check.md): an RC
  // build reads "Spam Avenger · RC05 (1.0.94)"; a
  // published build (label "") reads "Spam Avenger ·
  // 1.0.87" — name and plain version, no parentheses,
  // no dangling separator. Pure: the tests drive both
  // modes. showPanel renders the same text as two
  // spans — the name (with the RC tag) and the version
  // — because the version span is the clickable half
  // (the update check below); the two spans' text
  // concatenates to exactly this string.
  function saHeaderText(label, version) {
    if (label) {
      return "\uD83D\uDEE1\uFE0F Spam Avenger \u00B7 " +
        label + " (" + version + ")";
    }
    return "\uD83D\uDEE1\uFE0F Spam Avenger \u00B7 " +
      version;
  }

  // Click-to-check for updates (v1.0.94, the queued
  // version feature): Firefox gives extensions no
  // runtime.requestUpdateCheck, so the check reads the
  // latest release of the project's GitHub repo —
  // every publish lands there — and compares it with
  // the running version. Store installs still
  // auto-update on their own; this is a manual check
  // for when the user wants to know now.
  // ATN fix (v1.0.93): the check reads the releases LIST
  // of this add-on's own repository (spam-avenger-thunderbird,
  // split out of the shared project repo) and takes the
  // first plain version tag (v1.0.93 shape). The update
  // link points at THIS add-on's ATN listing.
  var SA_RELEASES_API =
    "https://api.github.com/repos/SeraphSheriff/spam-avenger-thunderbird/releases?per_page=30";
  var SA_ATN_URL =
    "https://addons.thunderbird.net/en-US/thunderbird/addon/spam-avenger-for-thunderbird/";

  // Numeric dotted-version compare: -1 when a < b, 0
  // when equal, 1 when a > b, null when either side
  // won't parse. A leading "v" (the GitHub tag shape)
  // is ignored and missing parts count as 0, so
  // "1.0.9" < "1.0.10" and "v1.0.87" === "1.0.87".
  // Pure: the tests drive it directly.
  function saVersionCompare(a, b) {
    function parts(v) {
      var raw = String(v == null ? "" : v)
        .replace(/^v/i, "").split(".");
      var out = [];
      for (var i = 0; i < raw.length; i++) {
        if (!/^\d+$/.test(raw[i])) return null;
        out.push(parseInt(raw[i], 10));
      }
      return out.length ? out : null;
    }
    var pa = parts(a), pb = parts(b);
    if (!pa || !pb) return null;
    var n = Math.max(pa.length, pb.length);
    for (var j = 0; j < n; j++) {
      var x = pa[j] || 0, y = pb[j] || 0;
      if (x < y) return -1;
      if (x > y) return 1;
    }
    return 0;
  }

  // The verdict for a check: "update" when the latest
  // release is newer than the running build, "current"
  // when they match, "ahead" when the running build is
  // newer than the latest release (a test build), and
  // "unknown" when the lookup produced nothing usable
  // (a failed fetch hands in null) — the pane reports
  // that one quietly. Pure: the tests drive it.
  function saUpdateVerdict(running, latestTag) {
    if (!latestTag) return "unknown";
    var c = saVersionCompare(running, latestTag);
    if (c === null) return "unknown";
    return c < 0 ? "update" : (c > 0 ? "ahead" : "current");
  }

  // The store page for the browser in use: Firefox
  // users get the AMO listing, everyone else the
  // Chrome Web Store item (the extension's only other
  // storefront). Pure but for the UA string handed in:
  // the tests drive it directly.
  function saStoreUrl(userAgent) {
    return SA_ATN_URL;
  }

  // The first release tag in the list that is a plain
  // Thunderbird version tag (v<digits>.<digits>.<digits>,
  // nothing after) — suffixed tags from the original extension never
  // match, so they are skipped. Null when none qualifies.
  function saPickTbReleaseTag(list) {
    if (!Array.isArray(list)) return null;
    for (var i = 0; i < list.length; i++) {
      var t = list[i] && list[i].tag_name;
      if (typeof t === "string" && /^v\d+\.\d+\.\d+$/.test(t)) {
        return t;
      }
    }
    return null;
  }

  // Form lanes (v1.0.64): some hosts act ONLY on reports filed
  // through their own abuse form — the hyperscaler clouds
  // (lib/analyze.js sets a.hyperscaler for Google Cloud / AWS /
  // Azure blocks) and OVHcloud (the v1.0.27 contact/org match in
  // renderResult). For those hosts the panel builds NO email
  // complaint (Michael's call, 2026-10-28): an emailed complaint
  // is deflected to the form anyway, so the section is a FORM
  // KIT instead — the prepared evidence block (lib
  // buildFormEvidence) plus a button opening the provider's
  // form below. Form URLs verified live 2026-10-28. The AWS
  // entry is the abuse-report page AWS itself prints in its
  // blocks' RDAP remarks ("For fastest response, please submit
  // abuse reports via the AWS webform").
  var HYPER_FORM_HINTS = {
    google: { label: "Google Cloud",
      url: "https://support.google.com/code/contact/cloud_platform_report",
      linkText: "support.google.com/code/contact/cloud_platform_report",
      // v1.0.65: the one form-specific pick Joe has to make on
      // the Google form — the spam these reports cover comes
      // off Compute Engine VMs, so that's the service to pick.
      pick: "For the service question, pick Compute Engine.",
      // v1.0.69 (combined): per-field steps — the Google form
      // (verified live 2026-11-02) splits the report across
      // its own boxes, and one paste fits none of them: its
      // "Abuse details" box caps at 1,000 characters and the
      // headers go in as an uploaded log file instead. Each
      // field below names the form's box and carries the
      // evidence slice that box wants (lib
      // buildFormFieldEvidence builds the slices). The form's
      // name/email boxes are the reporter's own — steps never
      // cover identity fields, only evidence fields.
      // Public 1.0.72: the intro closes with Michael's
      // past-details line (his call, Nov 8 2026) — Google
      // Support's form offers details from the reporter's
      // earlier cases ("Use past details", on the left of
      // the form), and Joe should hear up front that the
      // memory is Google's, not the addon's, before it
      // startles him. Google's kit only: the panel is a
      // Google Support feature.
      // v1.0.74 (queued-google-form-signin-note.md,
      // Michael's tap Nov 21 2026): one more startle of the
      // same class, answered the same way — the page's
      // header carries a "Sign in" button that reads like
      // a developer login is required. It isn't: Michael
      // filed the form signed out the same evening and
      // Google emailed a "Verify your email now" link
      // instead. The sentence sits just ahead of the
      // past-details closer, so that line still closes the
      // intro. Google's kit only, like the closer.
      fieldsIntro: "The form's first boxes are your name and " +
        "email address \u2014 those are yours to fill in, and " +
        "Spam Avenger never prepares them. The steps below " +
        "cover the form's evidence fields, one box at a time. " +
        "Ignore the Sign in button at the top of Google's " +
        "page \u2014 you don't need a Google account to file " +
        "this. Google will email you a link to verify your " +
        "address instead. " +
        "Google may offer details from your earlier reports " +
        "on the left side of this form. That's Google " +
        "remembering your past cases, not Spam Avenger " +
        "\u2014 use them or ignore them.",
      fields: [
        { box: "Abuse date",
          help: "The day the message arrived, in the date " +
            "box's YYYY-MM-DD shape.",
          copy: "date" },
        { box: "Abuse details",
          help: "Google caps this box at 1,000 characters, " +
            "so this copy is the short version: the IP, the " +
            "message facts, and the links. The full headers " +
            "go in the logs upload below, not here.",
          copy: "googleDetails" },
        { box: "Additional logs",
          help: "This one is a file upload, not a paste box. " +
            "Copy the log text, save it as a plain text file " +
            "(for example abuse-log.txt), and upload that file.",
          copy: "logs" } ] },
    aws: { label: "Amazon AWS",
      url: "https://support.aws.amazon.com/#/contacts/report-abuse",
      linkText: "support.aws.amazon.com/#/contacts/report-abuse",
      // v1.0.69 (combined): per-field steps, mapped from what
      // AWS itself says a report must carry (Trust & Safety
      // reporting FAQ + the report-aws-abuse knowledge-center
      // article, checked 2026-11-02: type of abuse, dates and
      // times with the time zone, source IP addresses, log
      // extracts, and the specific URLs for abusive content).
      // The form itself is a script-driven page whose boxes
      // could not be read directly, so these steps follow
      // AWS's published requirements rather than its pixels.
      // v1.0.88: Michael walked the real form live (Nov 24
      // 2026) and the published-requirements map was wrong
      // about the wizard's shape — there is no incident
      // block and no log-extract box on it. The steps below
      // are the walked form: an intro page (its orange
      // sign-in button is for AWS customers; the report
      // wizard below it is the anonymous path), then the
      // wizard proper. A reporter-details step exists in
      // the wizard; those boxes are the user's own and
      // are never prepared or filled. Since v1.0.88 the
      // button also stashes the case, and reportfill's
      // guide pane fills the form on the page itself (the
      // GoDaddy / nameabuse treatment); these steps stay
      // as the by-hand path.
      // v1.0.89: his live test of v1.0.88 corrected the
      // wizard's shape once more — the first step carries
      // ONLY the AWS / Amazon.com choice (Next stays
      // disabled until a pick), and the step then reveals
      // itself progressively: picking AWS renders the
      // Category dropdown below the cards, and choosing
      // Email reveals a Type of abuse dropdown, one big
      // "Complete email header and body" box, an optional
      // URL box, and an optional Comments box capped at
      // 10,000 characters. The steps below now follow
      // that order: the choice first, the details after.
      fieldsIntro: "The form opens on an intro page. Its " +
        "orange sign-in button is for AWS customers \u2014 " +
        "the abuse report wizard below it is the anonymous " +
        "path, and Spam Avenger's guide pane opens on the " +
        "form and walks it with you. A later step asks for " +
        "your own name and email \u2014 those are yours to " +
        "fill in, and Spam Avenger never prepares them. " +
        "The wizard's first step is the AWS or Amazon.com " +
        "choice by itself \u2014 the guide pane picks AWS " +
        "there \u2014 and the steps below then cover the " +
        "details that choice reveals, field by field.",
      fields: [
        { box: "AWS or Amazon.com",
          help: "The wizard's first step is this choice " +
            "by itself \u2014 pick AWS, then Next. This " +
            "report is about an AWS resource, not an " +
            "Amazon.com order; the guide pane picks AWS " +
            "for you and will switch it back if " +
            "Amazon.com gets picked. Nothing to paste " +
            "here.",
          copy: null },
        { box: "Category",
          help: "This dropdown appears once AWS is " +
            "picked. Pick Email \u2014 this report is about " +
            "a message sent from an AWS address, and " +
            "picking Email is what reveals the rest of " +
            "the form. The guide pane sets it for you " +
            "when it can.",
          copy: null },
        { box: "Type of abuse",
          help: "Pick the spam / phishing option \u2014 AWS " +
            "routes the report by it. Nothing to paste " +
            "here; the guide pane picks it when the option " +
            "matches.",
          copy: null },
        { box: "Complete email header and body",
          help: "The whole message in one paste \u2014 the " +
            "full headers and the body together, exactly " +
            "as the form's own helper text asks. The guide " +
            "pane fills this box for you.",
          copy: "headersBody" },
        { box: "URL of abusive email content",
          help: "Optional. The page the message links to, " +
            "exactly as it appeared \u2014 un-defanged, like " +
            "every URL box. The guide pane fills it when " +
            "the message carries a link.",
          copy: "urls" },
        { box: "Comments",
          help: "Optional \u2014 the form caps this box at " +
            "10,000 characters. The short version of the " +
            "report: what arrived, from where, and when. " +
            "The guide pane fills it for you.",
          copy: "description" } ],
      // v1.0.73 (queued-guided-form-fields.md): the same
      // form, walked for the LINK-host report \u2014 the kit
      // above covers a sender on AWS; these cover a site
      // AWS hosts that the spam advertises (the form fields
      // Michael's own link-host filing used on Nov 21 2026).
      // The form's front door separates reports about an
      // email resource from reports about a hosted resource;
      // a link report takes the hosted door. If the form
      // will not take the report at all, AWS's abuse desk
      // also reads email \u2014 trustandsafety@support.aws.com
      // \u2014 and the intro below says so on the panel.
      linkPick: "Front door: this report is about a site " +
        "AWS hosts, not about mail AWS sent \u2014 take the " +
        "hosted-resource door if the form offers one. For " +
        "the abuse type, the substance is \u201chosting a " +
        "site advertised in spam\u201d; the form has no " +
        "exact choice for that (and \u201cPhishing\u201d " +
        "fits only when the page itself harvests " +
        "credentials), so pick the closest website-abuse " +
        "wording it offers.",
      linkFieldsIntro: "Same form as the sender report " +
        "above, different facts \u2014 these steps are for " +
        "the hosted site. If the form won't take the " +
        "report, the same facts can be emailed to " +
        "trustandsafety@support.aws.com instead.",
      linkFields: [
        { box: "Complete email header and body",
          help: "The whole message in one paste \u2014 for a " +
            "report that arrived by email, the form wants " +
            "the header and the body together.",
          copy: "headersBody" },
        { box: "URL of abusive email content",
          help: "The advertised page's address, exactly " +
            "as it appeared \u2014 un-defanged, like the " +
            "sender report's URL box.",
          copy: "urls" },
        { box: "Comments",
          help: "What this report is, in the hosting " +
            "frame: the site is hosted by AWS and was " +
            "advertised in spam. The form caps this box " +
            "at 10,000 characters; the text below fits.",
          copy: "linkComment" } ],
      // v1.0.74 (queued-aws-email-lane.md, Michael's call
      // Nov 23 2026): the email door, restored for THIS
      // desk only. AWS's own form names an email fallback
      // for people who can't use the form — its Trust &
      // Safety desk, the same address the v1.0.73 link kit
      // above already names in its intro — and Michael
      // filed by email himself that morning and prefers
      // the lane. So the mail kit below the form steps
      // offers the complaint by email too: the same
      // complaint the lib built (subject and body, full
      // sample riding in the body as on every email kit),
      // addressed to this desk, opened in Thunderbird in one
      // click. The form lane above stays exactly as it
      // was — this is an ADDITIONAL door, not a swap, and
      // no other form lane gains one: their desks deflect
      // email by policy, which is why they are form kits
      // at all.
      emailTo: "trustandsafety@support.aws.com" },
    azure: { label: "Microsoft Azure",
      // The MSRC URL carries its picks with it —
      // ThreatType=IpAddress + IncidentType=Spam pre-picked
      // (Michael's link, Nov 2 2026, out of his Outlook test of
      // an Azure-hosted spam whose panel only offered the
      // abuse@microsoft.com email). `fact` is his one
      // information line, and `showLink` prints the
      // parameterized link under the evidence box — both
      // stay. v1.0.70 reworks the kit around the form's real
      // shape, from Michael's screenshots of his hand filing
      // (Nov 2 2026): the form has TWO text boxes on two
      // steps. The Contact Information step's Additional
      // information box caps at 15,000 characters — the
      // v1.0.69 mirror-complaint details block (8000-char
      // header cap) FITS it (his paste used ~9,200), so the
      // block stays, retargeted as that box's step slice
      // ("additionalInfo"). The Report Details step's
      // Report notes box caps at 2,000, so it gets a short
      // slice instead ("msrcNotes": facts + defanged links,
      // no headers). Between them sit the Source IP box and
      // the Incident date / time / Time zone pickers. Azure
      // now declares `fields` like the other three lanes —
      // one step per real box, in the form's order, each
      // slice built by lib buildFormFieldEvidence — and the
      // evidence box above the steps holds the standard
      // block, same as theirs. The old standalone
      // copy-details button is retired; the steps carry
      // their own copy buttons.
      url: "https://msrc.microsoft.com/report/abuse?ThreatType=IpAddress&IncidentType=Spam",
      linkText: "https://msrc.microsoft.com/report/abuse?ThreatType=IpAddress&IncidentType=Spam",
      fact: "This host takes abuse reports through its web form; the form is where a case gets opened.",
      showLink: true,
      fieldsIntro: "The form's Contact Information step " +
        "comes first \u2014 its name and email boxes are " +
        "yours to fill in, and Spam Avenger never prepares " +
        "them. The steps below cover the form's evidence " +
        "boxes, in the form's order.",
      fields: [
        { box: "Additional information",
          help: "On the form's Contact Information step. " +
            "This is the big paste: the full report, with " +
            "the complete headers. The box caps at 15,000 " +
            "characters, and this copy fits it.",
          copy: "additionalInfo" },
        { box: "Source IP address",
          help: "On the Report Details step, the form gives " +
            "the source IP its own box. The Source port, " +
            "Destination IP address, and Destination port " +
            "boxes are optional \u2014 for email spam, leave " +
            "them blank.",
          copy: "ip" },
        { box: "Incident date and time",
          help: "The form splits this into three required " +
            "boxes: Incident date, Incident time, and Time " +
            "zone. The box below gives the message's moment " +
            "in UTC \u2014 set the form's date and time boxes " +
            "from it, and pick UTC/GMT in the Time zone box " +
            "if it's offered.",
          copy: "incidentStamp" },
        { box: "Report notes",
          help: "On the Report Details step. This box caps " +
            "at 2,000 characters, so this copy is the short " +
            "version: the facts and the defanged links, no " +
            "headers \u2014 the full headers ride in the " +
            "Additional information paste above.",
          copy: "msrcNotes" } ] },
    alibaba: { label: "Alibaba Cloud",
      // v1.0.80: the fourth hyperscaler form lane (lib
      // hyperscalerOf's "alibaba"). Alibaba Cloud's abuse
      // desk answered Michael's emailed fkjigh.com
      // complaint within minutes (Nov 24 2026) but closed
      // by directing reports to its Reporting Center —
      // the form-preference pattern the other three lanes
      // exist for. Alibaba's own reporting documentation
      // names the path: in the Reporting Center,
      // "Illegal Information Reporting" is the door for a
      // domain or website carrying illegal or harmful
      // information (spam and fraud included), with valid
      // proof of the abuse attached; "Infringement
      // Reporting" is the separate intellectual-property
      // door. The Center is a script-driven page whose
      // boxes could not be read directly and which has
      // not been walked end-to-end, so the steps below
      // follow Alibaba's published guidance rather than
      // its pixels — the AWS kit's discipline — and the
      // intro says the guide is provisional in so many
      // words. The desk's email stays as a second door
      // (emailTo, with its own heading/note): Alibaba's
      // docs list DomainAbuse@service.aliyun.com as a
      // reporting method in its own right, and the desk
      // demonstrably reads it.
      url: "https://www.alibabacloud.com/report",
      linkText: "www.alibabacloud.com/report",
      fact: "This host takes abuse reports through its Reporting Center; accepted reports are forwarded to the reported party within 5 business days.",
      fieldsIntro: "This guide is provisional \u2014 the " +
        "Reporting Center hasn't been walked end-to-end " +
        "yet, so these steps follow Alibaba Cloud's own " +
        "published reporting guidance. The Center may ask " +
        "you to sign in with an Alibaba Cloud account. " +
        "Your name and email boxes are yours to fill in, " +
        "and Spam Avenger never prepares them. The steps " +
        "below cover the report itself.",
      fields: [
        { box: "Report type",
          help: "Choose \u201CIllegal Information " +
            "Reporting\u201D \u2014 the path for a domain " +
            "or website carrying illegal or harmful " +
            "content, spam and fraud included. " +
            "\u201CInfringement Reporting\u201D is the " +
            "separate door for intellectual-property " +
            "claims; it is not this one. Nothing to " +
            "paste here.",
          copy: null },
        { box: "Description",
          help: "What happened, in facts only: the " +
            "message, where it came from, and when. This " +
            "copy is the source IP, the sender, the " +
            "subject, the date, and the message's links, " +
            "defanged.",
          copy: "description" },
        { box: "Proof of abuse",
          help: "Alibaba asks for valid proof of the " +
            "abuse. For an email, the proof is the " +
            "message itself: save the full original " +
            "message as a plain text (.txt) file, " +
            "headers included, and upload that file " +
            "where the form takes evidence. This copy is " +
            "the same evidence in paste form \u2014 the " +
            "Received line and the full headers.",
          copy: "logs" },
        { box: "URLs in the message",
          help: "The specific addresses the message " +
            "carried, un-defanged exactly as they " +
            "appeared \u2014 a URL box needs the literal " +
            "addresses.",
          copy: "urls" } ],
      emailTo: "DomainAbuse@service.aliyun.com" }
  };

  // The fourth form lane: OVHcloud (same shape as the table
  // above; its detection is the v1.0.27 contact/org match in
  // renderResult, not a.hyperscaler). The URL is the one the
  // retired v1.0.27 hint chip linked.
  // v1.0.98 guide-content audit (Dec 21 2026): the
  // per-field steps below are SENDER-lane bindings —
  // Location's copy key resolves to the sending IP,
  // truthful only when OVHcloud hosts the sender.
  // They render in the sender kit alone; the payload
  // host door and the link-host kit must never render
  // them (that binding is the Gmail build's live bug:
  // the sender IP in the OVHcloud Location box on a
  // hosted-payload report, flagged "Not an OVHcloud
  // IP"). The payload door's evidence carries the
  // site's own Website IP instead.
  var OVH_FORM_HINT = { label: "OVHcloud",
    url: "https://www.ovhcloud.com/en/abuse/",
    linkText: "ovhcloud.com/en/abuse",
    // v1.0.69 (combined): per-field steps, mapped from
    // OVHcloud's own abuse-form terms (checked 2026-11-02: a
    // valid report gives the location of the activity — a
    // URL or an IP address — a description of the
    // infringement, and logs/technical elements; OVHcloud's
    // FAQ adds that a category is picked first and that only
    // logs and technical elements are forwarded to the
    // service owner, with no personal data in those fields).
    fieldsIntro: "The form asks who you are and wants an " +
      "email address for the outcome \u2014 those are yours " +
      "to fill in, and Spam Avenger never prepares them. " +
      "The steps below cover the report's evidence fields.",
    fields: [
      { box: "Category",
        help: "Pick the category for unsolicited email / " +
          "spam \u2014 OVHcloud routes the report by it. " +
          "Nothing to paste here.",
        copy: null },
      { box: "Location",
        help: "OVHcloud asks for the location of the " +
          "reported activity, a URL or an IP address. For " +
          "email spam that is the sending IP address.",
        copy: "ip" },
      { box: "Description",
        help: "OVHcloud requires a description of what " +
          "happened, and sends it to the service owner " +
          "\u2014 so this copy is facts only: what " +
          "arrived, from where, and when. No names, no " +
          "personal information.",
        copy: "description" },
      { box: "Logs / technical elements",
        help: "OVHcloud forwards only logs and technical " +
          "elements to the service owner, and says to keep " +
          "personal data out of these fields. This copy is " +
          "the message's Received line and full headers " +
          "\u2014 give it a once-over for your own address " +
          "before you submit.",
        copy: "logs" } ] };

  // Tiny DOM builder: h("div", {class: "x", id: "y"}, childEl, "text", ...)
  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) {
      for (var k in attrs) {
        if (!Object.prototype.hasOwnProperty.call(attrs, k)) continue;
        if (k === "class") el.className = attrs[k];
        else el.setAttribute(k, attrs[k]);
      }
    }
    for (var i = 2; i < arguments.length; i++) {
      var c = arguments[i];
      if (c == null || c === false) continue;
      el.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    }
    return el;
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  // v1.0.98 (Michael's button test, Dec 21 2026): the
  // form buttons said "Copied!" whether or not anything
  // copied. The evidence boxes no longer render (the leg
  // details folds are deleted), so select-and-copy on
  // the detached box copies nothing, and a clipboard
  // writeText that rejects (focus/permission) was
  // swallowed with copied=true set optimistically — the
  // Alibaba/OVHcloud buttons opened their forms with no
  // copy and no guide case. One honest copy path for
  // every button: clipboard first (the wrapper at the
  // foot of this file records lastCopied for the
  // compose substitution), and on rejection — or no
  // clipboard API — an ATTACHED temporary box carries
  // the select-and-copy. Resolves true only when a
  // copy actually landed; labels read the verdict.
  function saCopyText(text) {
    text = String(text || "");
    function viaBox() {
      try {
        var tmp = h("textarea", {});
        tmp.value = text;
        tmp.style.position = "fixed";
        tmp.style.left = "-9999px";
        tmp.style.top = "0";
        document.body.appendChild(tmp);
        tmp.focus();
        tmp.select();
        var ok = document.execCommand("copy");
        tmp.remove();
        return !!ok;
      } catch (e) { return false; }
    }
    if (!text) return Promise.resolve(false);
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).then(
        function () { return true; },
        function () { return viaBox(); });
    }
    return Promise.resolve(viaBox());
  }
  // Copy, then swap the label to the honest verdict for
  // six seconds and restore it.
  function saCopyLabel(labelEl, text, okText, failText) {
    var origLabel = labelEl.textContent;
    return saCopyText(text).then(function (copied) {
      labelEl.textContent = copied ? okText : failText;
      setTimeout(function () {
        labelEl.textContent = origLabel;
      }, 6000);
      return copied;
    });
  }

  function accountIndex() {
    var m = location.pathname.match(/\/mail\/u\/(\d+)/);
    return m ? m[1] : "0";
  }

  // Public 1.0.72 release (internal build .73): the
  // signed-in account's own email address, for the send-as
  // hint (lib sendAsHintFor).
  // Thunderbird's panel has no account control to read the address
  // from, so this always returns "" and the lib falls back to its
  // custom-domain rule. (The original extension read it off the
  // webmail page's account control; that page does not exist here.)
  function signedInAccountEmail() {
    return "";
  }

  // The account holder's display name. The own-forward
  // catch corroborates a send-as forward by the sender's
  // display name matching the holder's. No readable name
  // returns "" and that corroborator simply goes absent —
  // never an error.
  // As signedInAccountEmail above: no account control exists in
  // Thunderbird's panel, so this always returns "" and the
  // own-forward corroborator that uses the name simply goes absent.
  function signedInAccountName() {
    return "";
  }

  function messageOpen() {
    // A message/thread view has a legacy message id in the DOM.
    return !!document.querySelector("[data-legacy-message-id]");
  }

  // Public 1.0.72 release (internal build .73): the
  // own-forward catch (queued-own-forward-catch.md) — page
  // signals for one message element: its visible sender
  // (the name span's email attribute, or the address shown
  // beside it), the sender's display name (the same span's
  // name attribute, or its text), the recipients (their
  // email attributes, on the header's .g2 chips and any
  // other addressed node in the header block, the sender
  // itself excluded), and whether its body carries
  // Thunderbird's "Forwarded message" block. A collapsed message
  // renders none of these, so its signals come back empty
  // and every decision built on them degrades to the old
  // behavior. Any signal that cannot be read is simply
  // absent — never an error.
  function pageMessageSignals(el) {
    var sig = { senderEmail: "", senderName: "",
      recipientEmails: [], bodyText: "" };
    if (!el) return sig;
    try {
      var nameEl = el.querySelector(".gD");
      var em = nameEl ? nameEl.getAttribute("email") : null;
      if (em) sig.senderEmail = em;
      if (nameEl) {
        var nm = nameEl.getAttribute("name") ||
          (nameEl.textContent || "");
        if (nm && nm.trim()) sig.senderName = nm.trim();
      }
      if (!sig.senderEmail) {
        var goEl = el.querySelector(".go");
        var m = goEl && (goEl.textContent || "")
          .match(/([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
        if (m) sig.senderEmail = m[1];
      }
      var seen = {};
      function addRcpt(node) {
        var a = node && node.getAttribute &&
          node.getAttribute("email");
        if (a && !seen[a]) {
          seen[a] = true;
          sig.recipientEmails.push(a);
        }
      }
      var rEls = el.querySelectorAll(".g2[email]");
      for (var i = 0; i < rEls.length; i++) addRcpt(rEls[i]);
      var hb = el.querySelector(".hb");
      if (hb) {
        var hEls = hb.querySelectorAll("[email]");
        for (var j = 0; j < hEls.length; j++) {
          if (hEls[j] !== nameEl) addRcpt(hEls[j]);
        }
      }
      var bodyEl = el.querySelector(".a3s");
      sig.bodyText = bodyEl ? (bodyEl.textContent || "") : "";
    } catch (e) {}
    return sig;
  }

  function messageElById(mid) {
    var els = document.querySelectorAll("[data-legacy-message-id]");
    for (var i = 0; i < els.length; i++) {
      if (els[i].getAttribute("data-legacy-message-id") === mid) {
        return els[i];
      }
    }
    return null;
  }

  // The lib detector's verdict for one message element:
  // its own signals plus the thread subject and the
  // signed-in account's address and holder name.
  function ownForwardOnPage(el) {
    var SA = window.SpamAvenger;
    if (!el || !SA || !SA.ownForwardVerdict) return false;
    var sig = pageMessageSignals(el);
    var subjEl = document.querySelector("h2.hP");
    return SA.ownForwardVerdict({
      subject: subjEl ? (subjEl.textContent || "") : "",
      senderEmail: sig.senderEmail,
      senderName: sig.senderName,
      bodyText: sig.bodyText,
      recipientEmails: sig.recipientEmails,
      accountEmail: signedInAccountEmail(),
      accountName: signedInAccountName()
    });
  }

  function currentMessageId() {
    var els = document.querySelectorAll("[data-legacy-message-id]");
    if (!els.length) return null;
    // Public 1.0.72 release (internal build .73): in a
    // mixed thread (the Oct 28 shape — the user's own
    // APWG/CISA forward sitting above the original spam),
    // anchor on the first message that is NOT the user's
    // own forward when the top one is, so the panel traces
    // the original instead of failing on the forward. When
    // nothing can be told apart, the first message anchors,
    // exactly as before.
    if (els.length > 1 && ownForwardOnPage(els[0])) {
      for (var i = 1; i < els.length; i++) {
        if (!ownForwardOnPage(els[i])) {
          return els[i].getAttribute("data-legacy-message-id");
        }
      }
    }
    return els[0].getAttribute("data-legacy-message-id");
  }

  // v1.0.66: per-message action history (Michael's ask, 2026-10-31).
  // When the user LAUNCHES a lane for a message — opens the FTC or
  // Safe Browsing form, opens the complaint compose, gets the
  // forward addressed, opens Thunderbird's own report dialog — the panel
  // remembers it, keyed by the message, so coming back to the same
  // email shows "✓ Launched <when>" instead of inviting a duplicate
  // run. The store holds ONLY message keys, lane names, and
  // timestamps — no subjects, addresses, URLs, or complaint text —
  // in chrome.storage.local under one key, pruned to the 100 most
  // recently touched messages. The wording is "Launched"/"Opened",
  // never "Sent"/"Submitted": the user reviews and sends or
  // submits everything themselves, outside this panel.
  // [sa-history-helpers-begin]
  var SA_HISTORY_KEY = "saActionHistory";
  var SA_HISTORY_MAX = 100;
  var SA_LANES = ["complaint", "ftc", "sb", "fwd", "google", "pid",
    "website", "registrar", "linkhost", "spoofnotice"];

  // The record key for a message: the analysis Message-ID (the
  // header, from lib/analyze.js) when there is one, else the legacy
  // message id. Null when neither exists — history is
  // simply skipped for such a message.
  function saHistoryKey(analysis, legacyId) {
    var mid = (analysis && analysis.messageId)
      ? String(analysis.messageId).trim() : "";
    if (mid) return mid;
    var leg = legacyId ? String(legacyId).trim() : "";
    return leg || null;
  }

  function saNewestTs(rec) {
    var n = 0;
    if (rec && typeof rec === "object") {
      for (var k in rec) {
        if (Object.prototype.hasOwnProperty.call(rec, k) &&
            typeof rec[k] === "number" && rec[k] > n) n = rec[k];
      }
    }
    return n;
  }

  // Drops malformed records and keeps at most `max` messages —
  // the ones whose newest lane timestamp is most recent.
  function saPruneHistory(hist, max) {
    var out = {};
    if (!hist || typeof hist !== "object") return out;
    var keys = Object.keys(hist).filter(function (k) {
      return hist[k] && typeof hist[k] === "object" &&
        saNewestTs(hist[k]) > 0;
    });
    keys.sort(function (x, y) {
      return saNewestTs(hist[y]) - saNewestTs(hist[x]);
    });
    var keep = keys.slice(0,
      (typeof max === "number" && max > 0) ? max : SA_HISTORY_MAX);
    keep.forEach(function (k) { out[k] = hist[k]; });
    return out;
  }

  // "10:15 AM" — local time only (the badge form of a timestamp).
  // A non-number or non-positive ts is no timestamp at all
  // (new Date(null) is the epoch, not an invalid date) — "".
  function saFormatTime(ts) {
    if (typeof ts !== "number" || !(ts > 0)) return "";
    var d = new Date(ts);
    if (isNaN(d.getTime())) return "";
    var hrs = d.getHours();
    var ap = hrs < 12 ? "AM" : "PM";
    var h12 = hrs % 12;
    if (h12 === 0) h12 = 12;
    var min = d.getMinutes();
    if (min < 10) min = "0" + min;
    return h12 + ":" + min + " " + ap;
  }

  // "Oct 31, 10:15 AM" — local time, no year (the store prunes to
  // the last 100 touched messages, so a record is never old).
  function saFormatWhen(ts) {
    if (typeof ts !== "number" || !(ts > 0)) return "";
    var d = new Date(ts);
    if (isNaN(d.getTime())) return "";
    var months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
      "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    return months[d.getMonth()] + " " + d.getDate() + ", " +
      saFormatTime(ts);
  }

  function saLaunchedText(ts) {
    return "\u2713 Launched " + saFormatWhen(ts);
  }

  function saOpenedText(ts) {
    return "\u2713 Complaint opened " + saFormatWhen(ts);
  }

  // v1.0.66-test2: the badge that rides on a lane's OUTER control
  // (its section toggle or action-row button — the always-visible
  // part). test1's marks were small status lines under rows and
  // inside collapsed sections, so on a fresh panel a returning
  // user saw literally no change (Michael's live test). The
  // badge text is short — "✓ 10:42 AM" — and the full launched
  // line rides in its title attribute.
  function saBadgeText(ts) {
    var t = saFormatTime(ts);
    return t ? "\u2713 " + t : "\u2713";
  }

  function saBadgeTitle(lane, ts, already) {
    if (already) return "Already reported to Google \u2713";
    return lane === "complaint"
      ? saOpenedText(ts) : saLaunchedText(ts);
  }

  // Creates the badge span on `el` (a lane's toggle/button) or
  // updates the one already there. Finds an existing badge among
  // el's children by class, so repeat calls never stack badges.
  // Appended LAST, after the caret/glyph and label children —
  // for Forward that means after (never inside) the .sf-acc-label
  // span its machinery rewrites. Any DOM failure is swallowed:
  // a badge must never break the lane it decorates.
  function saBadgeOnElement(el, lane, ts, already) {
    if (!el) return null;
    try {
      var badge = null;
      var kids = el.childNodes || [];
      for (var i = 0; i < kids.length; i++) {
        if (kids[i] && kids[i].className === "sf-done-badge") {
          badge = kids[i];
          break;
        }
      }
      if (!badge) {
        badge = document.createElement("span");
        badge.className = "sf-done-badge";
        el.appendChild(badge);
      }
      badge.textContent = saBadgeText(ts);
      badge.setAttribute("title", saBadgeTitle(lane, ts, already));
      return badge;
    } catch (e) {
      return null;
    }
  }

  // What a lane's status line should be preset to on panel open:
  // the launched/opened line when a record exists for the lane,
  // or null to leave the line alone. A status already showing
  // text from THIS session (e.g. a fresh click's "Report ready")
  // is never overwritten by the stale record.
  function saPresetText(currentText, rec, lane) {
    if (currentText) return null;
    if (!rec || typeof rec[lane] !== "number") return null;
    return lane === "complaint"
      ? saOpenedText(rec[lane]) : saLaunchedText(rec[lane]);
  }

  // Fire-and-forget: records lane=now for key in the store held
  // by `storage` (a chrome.storage.local-shaped object). Returns
  // true when a write was initiated. Every failure — no storage,
  // bad key, unknown lane, storage throwing — is swallowed and
  // reported as false; a lane must NEVER break or stall because
  // its history write failed.
  function saRecordLaunched(storage, key, lane, now) {
    if (!storage || !key || SA_LANES.indexOf(lane) === -1) return false;
    try {
      storage.get(SA_HISTORY_KEY, function (res) {
        try {
          var hist = (res && typeof res[SA_HISTORY_KEY] === "object" &&
            res[SA_HISTORY_KEY]) ? res[SA_HISTORY_KEY] : {};
          var next = {};
          Object.keys(hist).forEach(function (k) { next[k] = hist[k]; });
          var rec = {};
          if (next[key] && typeof next[key] === "object") {
            Object.keys(next[key]).forEach(function (l) {
              if (SA_LANES.indexOf(l) !== -1 &&
                  typeof next[key][l] === "number") rec[l] = next[key][l];
            });
          }
          rec[lane] = (typeof now === "number" && now > 0) ? now : Date.now();
          next[key] = rec;
          var payload = {};
          payload[SA_HISTORY_KEY] = saPruneHistory(next, SA_HISTORY_MAX);
          storage.set(payload, function () {
            try {
              if (typeof chrome !== "undefined" && chrome.runtime &&
                  chrome.runtime.lastError) { /* swallowed on purpose */ }
            } catch (e) {}
          });
        } catch (e) {}
      });
      return true;
    } catch (e) {
      return false;
    }
  }

  // Loads the history record for one message key (or null) and
  // hands it to cb. Any failure reports null — the panel just
  // renders without indicators, exactly as before v1.0.66.
  function saLoadLaunched(storage, key, cb) {
    function done(rec) { try { cb(rec || null); } catch (e) {} }
    if (!storage || !key || typeof cb !== "function") { done(null); return; }
    try {
      storage.get(SA_HISTORY_KEY, function (res) {
        var hist = (res && typeof res[SA_HISTORY_KEY] === "object" &&
          res[SA_HISTORY_KEY]) ? res[SA_HISTORY_KEY] : null;
        var rec = hist ? hist[key] : null;
        done(rec && typeof rec === "object" ? rec : null);
      });
    } catch (e) {
      done(null);
    }
  }
  // [sa-history-helpers-end]

  // The message key for the message the panel is currently
  // showing, captured at render time (renderResult). Top-level
  // lane machinery (tbForwardPhish) has no analysis object, so
  // it records against this; the DOM legacy id is the fallback
  // when no render captured a key.
  var sfCurrentMsgKey = null;

  function saStorageLocal() {
    try {
      if (typeof chrome !== "undefined" && chrome.storage &&
          chrome.storage.local) return chrome.storage.local;
    } catch (e) {}
    return null;
  }

  // Records a launched lane for the current message. Never
  // throws, never delays the caller.
  function recordLaunched(lane) {
    try {
      var key = sfCurrentMsgKey || saHistoryKey(null, currentMessageId());
      if (!key) return;
      saRecordLaunched(saStorageLocal(), key, lane, Date.now());
    } catch (e) {}
    saRecordSighting(lane);
    // v1.0.73 (queued-icann-escalation.md): a registrar
    // launch also lays down the report record the ICANN
    // escalation trigger counts — one per (registrar,
    // domain), earliest standing.
    if (lane === "registrar") {
      try { saWriteRegistrarReport(); } catch (e) {}
    }
  }

  // v1.0.72: repeat-offender memory — sightings. Where the
  // action history above is keyed by MESSAGE (what did I do
  // about this email), sightings are keyed by SENDER (what
  // have I reported about this IP / domain, across every
  // message): origin IP, From domain, date, the desk the lane
  // aimed at, and the action. v1.0.73 adds the message key, so
  // the count the lib reads back is distinct reports, not
  // lane launches. They live in the extension's own
  // chrome.storage.local under one key — never cookies, never
  // storage.sync, nothing leaves the machine — pruned to the
  // newest 500 by lib pruneSightings. A sighting is written
  // when a report lane LAUNCHES (recordLaunched above is the
  // one choke point every lane passes through) and once per
  // analysis with action "analyzed" (which the repeat note
  // never counts — opening a panel is not a report). If the
  // store is wiped (uninstall, a manual data clear), the
  // history simply resets and nothing else breaks.
  var SA_SIGHTINGS_KEY = "saSightings";

  // v1.0.73 (queued-icann-escalation.md): the registrar
  // report records the ICANN escalation counts, and its
  // dismissal memory. Same store, same rules as sightings:
  // chrome.storage.local only, nothing leaves the machine.
  // A record is { registrar (the lib's key), registrarName,
  // registrarAbuse, domain, registered, ip, host, ts } —
  // written when
  // the registrar lane launches, deduped per (registrar,
  // domain) with the earliest report standing, because the
  // trigger's age test reads the oldest. The dismissal map
  // is { registrarKey: countAtDismissal } — the offer stays
  // parked until the registrar's count grows past it.
  var SA_REGISTRAR_REPORTS_KEY = "saRegistrarReports";
  var SA_ICANN_DISMISSED_KEY = "saIcannEscalationDismissed";
  var ICANN_ESCALATION_URL =
    "https://icann-nsp.my.site.com/compliance/s/abuse-domain";

  function saWriteRegistrarReport() {
    var a = sfCurrentAnalysis;
    if (!a || !a.registrarInfo) return;
    var SA = window.SpamAvenger;
    if (!SA || !SA.icannRegistrarKey) return;
    var key = SA.icannRegistrarKey(a.registrarInfo);
    var domain = a.senderDomain || "";
    if (!key || !domain) return;
    var store = saStorageLocal();
    if (!store) return;
    store.get(SA_REGISTRAR_REPORTS_KEY, function (res) {
      var list = (res && res[SA_REGISTRAR_REPORTS_KEY]) || [];
      if (!Array.isArray(list)) list = [];
      for (var i = 0; i < list.length; i++) {
        if (list[i] && list[i].registrar === key &&
            list[i].domain === domain) {
          return; // already recorded — the earliest stands
        }
      }
      list.push({
        registrar: key,
        registrarName: a.registrarInfo.registrar || "",
        registrarAbuse: a.registrarInfo.registrarAbuse || "",
        domain: domain,
        registered: a.registrarInfo.registered || "",
        ip: a.ip || "",
        host: a.host || "",
        ts: Date.now()
      });
      var payload = {};
      payload[SA_REGISTRAR_REPORTS_KEY] = list;
      store.set(payload, function () {});
    });
  }

  // v1.0.73: download a text file the panel built (the
  // ICANN kit's CSV + evidence). Same Blob + object-URL
  // shape as any in-page download; the anchor is removed
  // and the URL revoked once the click has landed. Never
  // throws — a failed download leaves the form button's
  // other half (the form open) still working.
  function saDownloadText(filename, text) {
    try {
      var blob = new Blob([String(text || "")],
        { type: "text/plain" });
      var url = URL.createObjectURL(blob);
      var link = document.createElement("a");
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      setTimeout(function () {
        try { URL.revokeObjectURL(url); } catch (e) {}
        try { link.remove(); } catch (e) {}
      }, 4000);
    } catch (e) {}
  }

  // The analysis the panel is currently showing, captured at
  // render time — sightings and gating read the sender's IP /
  // domain from it, the same way lane machinery reads the
  // message key from sfCurrentMsgKey.
  var sfCurrentAnalysis = null;

  function saDeskFor(lane, a) {
    if (!a) return "";
    switch (lane) {
      case "complaint":
        return a.complaint ? String(a.complaint.to || "") : "";
      case "website":
        return a.websiteComplaint
          ? String(a.websiteComplaint.to || "")
          : (a.websiteHost ? String(a.websiteHost.org || "") : "");
      case "registrar":
        return a.registrarInfo
          ? String(a.registrarInfo.registrarAbuse || "") : "";
      case "linkhost":
        return a.linkComplaint
          ? String(a.linkComplaint.to || "")
          : (a.linkHost ? String(a.linkHost.org || "") : "");
      case "spoofnotice":
        return a.registrarInfo
          ? String(a.registrarInfo.registrarAbuse || "") : "";
      case "ftc": return "ReportFraud.ftc.gov (FTC)";
      case "sb": return "Google Safe Browsing";
      case "fwd": return "reportphishing@apwg.org + contact@cisa.dhs.gov";
      case "google": return "Google (Report phishing)";
      case "pid": return "the company (data-deletion demand)";
      default: return "";
    }
  }

  // v1.0.95 (spoofed-domain notice lane): a contact email
  // published on a website's own pages, read from the
  // probe's raw HTML under the standing footer rule —
  // mailto: links AND Cloudflare-scrambled data-cfemail
  // values (hex; the first byte is the XOR key) are both
  // real published addresses. An address at the site's
  // own domain outranks any other; obvious non-addresses
  // (schema namespaces, asset filenames, example domains)
  // are skipped. Null when the page publishes none — the
  // notice lane never guesses an address.
  function saSiteEmailFromHtml(html, ownDomain) {
    var s = String(html || "");
    if (!s) return null;
    var found = [];
    var m;
    var mailtoRx = /mailto:([^"'?>\s]+)/gi;
    while ((m = mailtoRx.exec(s)) !== null) {
      try { found.push(decodeURIComponent(m[1])); }
      catch (e) { found.push(m[1]); }
    }
    var cfRx = /data-cfemail="([0-9a-fA-F]+)"/g;
    while ((m = cfRx.exec(s)) !== null) {
      var hex = m[1];
      if (hex.length < 6 || hex.length % 2) continue;
      var key = parseInt(hex.slice(0, 2), 16);
      var dec = "";
      for (var i = 2; i < hex.length; i += 2) {
        dec += String.fromCharCode(
          parseInt(hex.slice(i, i + 2), 16) ^ key);
      }
      found.push(dec);
    }
    var emailRx = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    var junkRx = /w3\.org|sentry|example\.(com|org|net)$|\.(png|jpe?g|gif|svg|webp)$/i;
    var own = String(ownDomain || "").toLowerCase();
    var fallback = null;
    for (var j = 0; j < found.length; j++) {
      var addr = String(found[j] || "").trim().toLowerCase();
      if (!emailRx.test(addr) || junkRx.test(addr)) continue;
      if (own && addr.split("@").pop() === own) return addr;
      if (!fallback) fallback = addr;
    }
    return fallback;
  }

  // Fire-and-forget sighting write. Every failure is
  // swallowed: repeat memory must never break or stall a lane.
  // v1.0.73 (queued-repeat-counter-lane-launches.md): the
  // sighting also carries the current message key (`msg`),
  // and a REPORT sighting is skipped when this message
  // already has one against the same sender (same msg + IP +
  // domain) — one message worked through five lanes is one
  // report, and the store should say so at write time too.
  // (lib matchReports dedupes again at read time, which also
  // covers records written before the key existed.)
  function saWriteSighting(action, desk) {
    try {
      var a = sfCurrentAnalysis;
      var store = saStorageLocal();
      if (!a || !store) return;
      var SA = window.SpamAvenger;
      var msgKey = "";
      try {
        msgKey = sfCurrentMsgKey ||
          saHistoryKey(null, currentMessageId()) || "";
      } catch (e) {}
      var sighting = {
        ip: a.ip || "",
        domain: String(a.senderDomain || "").toLowerCase(),
        ts: Date.now(),
        desk: desk || "",
        action: action || "",
        msg: msgKey
      };
      store.get(SA_SIGHTINGS_KEY, function (res) {
        try {
          var list = (res && Array.isArray(res[SA_SIGHTINGS_KEY]))
            ? res[SA_SIGHTINGS_KEY] : [];
          if (sighting.action !== "analyzed" && sighting.msg) {
            var dup = list.some(function (s) {
              return s && s.action !== "analyzed" &&
                s.msg === sighting.msg &&
                String(s.ip || "") === sighting.ip &&
                String(s.domain || "").toLowerCase() ===
                  sighting.domain;
            });
            if (dup) return; // this message already reported it
          }
          list.push(sighting);
          var payload = {};
          payload[SA_SIGHTINGS_KEY] = (SA && SA.pruneSightings)
            ? SA.pruneSightings(list) : list.slice(-500);
          store.set(payload, function () {
            try {
              if (typeof chrome !== "undefined" && chrome.runtime &&
                  chrome.runtime.lastError) { /* swallowed */ }
            } catch (e) {}
          });
        } catch (e) {}
      });
    } catch (e) {}
  }

  function saRecordSighting(lane) {
    var a = sfCurrentAnalysis;
    saWriteSighting(lane, a ? saDeskFor(lane, a) : "");
  }

  // Loads the pruned sighting list (or []) and hands it to cb.
  // Any failure reports [] — the panel renders without the
  // repeat note, exactly as before v1.0.72.
  function saLoadSightings(cb) {
    function done(list) { try { cb(list || []); } catch (e) {} }
    var store = saStorageLocal();
    if (!store || typeof cb !== "function") { done([]); return; }
    try {
      store.get(SA_SIGHTINGS_KEY, function (res) {
        var list = (res && Array.isArray(res[SA_SIGHTINGS_KEY]))
          ? res[SA_SIGHTINGS_KEY] : [];
        var SA = window.SpamAvenger;
        done((SA && SA.pruneSightings)
          ? SA.pruneSightings(list) : list);
      });
    } catch (e) {
      done([]);
    }
  }

  // --- v1.0.72: background-worker messaging + site probing ---
  // The background worker (background.js) is a thin network
  // proxy: it fetches pages, DNS answers, and crt.sh lists the
  // content script cannot read itself. Every call resolves
  // null on ANY failure (no worker, timeout, bad reply) and
  // callers treat null as "no information" — the panel then
  // behaves exactly as it did before v1.0.72.
  function saBg(msg, timeoutMs) {
    return new Promise(function (resolve) {
      var done = false;
      var timer = setTimeout(function () {
        if (!done) { done = true; resolve(null); }
      }, timeoutMs || 12000);
      function finish(v) {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolve(v == null ? null : v);
      }
      try {
        if (typeof chrome === "undefined" || !chrome.runtime ||
            !chrome.runtime.sendMessage) {
          finish(null);
          return;
        }
        msg.sa = 1;
        chrome.runtime.sendMessage(msg, function (resp) {
          try {
            if (chrome.runtime.lastError) { finish(null); return; }
          } catch (e) {}
          finish(resp);
        });
      } catch (e) {
        finish(null);
      }
    });
  }

  function saProbeSiteHost(host) {
    // ATN fix: site probes are network lookups — they do
    // not fire at all until the user has opted in.
    if (!sfNetLookupsAllowed) return Promise.resolve(null);
    return saBg({ kind: "probe", host: host }, 15000);
  }

  // One DoH answer list via the worker, with lib
  // dnsAnswerList's semantics: [] for NXDOMAIN or an
  // answered-empty result, null on any error or uncertainty.
  function saDohAnswers(name, type) {
    return saBg({ kind: "doh", name: name, type: type }, 8000)
      .then(function (d) {
        if (!d || typeof d.Status !== "number") return null;
        if (d.Status === 3) return [];
        if (d.Status !== 0) return null;
        return Array.isArray(d.Answer) ? d.Answer : [];
      }).catch(function () { return null; });
  }

  // Origin discovery: when a website's public address belongs
  // to a front-door proxy network, hunt the REAL host through
  // the leaks such setups leave — subdomains that bypass the
  // front door (the classic grey-cloud set, plus every name
  // Certificate Transparency has ever seen for the domain),
  // the domain's own MX targets, and SPF ip4 mechanisms.
  // Resolves the origin IP, or null when no candidate is a
  // real non-front-door host (genuinely hidden from outside).
  function saDiscoverOrigin(domain) {
    var SA = window.SpamAvenger;
    if (!SA || !SA.websiteIpFor || !SA.pickOriginIp) {
      return Promise.resolve(null);
    }
    var root = String(domain || "").toLowerCase().replace(/\.$/, "");
    var D = (typeof window !== "undefined") ? window.SpamDemand : null;
    if (D && D.registrableDomain) {
      root = D.registrableDomain(root) || root;
    }
    if (!root || root.indexOf(".") === -1) {
      return Promise.resolve(null);
    }
    var names = ["mail", "cpanel", "webmail", "ftp", "direct",
      "dev", "origin", "panel", "server", "host"].map(function (p) {
        return p + "." + root;
      });
    var ips = [];
    function collect(ip) { if (ip) ips.push(ip); }
    return saBg({ kind: "crtsh", domain: root }, 12000)
      .then(function (subs) {
        if (Array.isArray(subs)) {
          subs.forEach(function (s) {
            if (names.indexOf(s) === -1) names.push(s);
          });
        }
        names = names.slice(0, 30);
        var jobs = names.map(function (n) {
          return SA.websiteIpFor(n).then(collect)
            .catch(function () {});
        });
        jobs.push(saDohAnswers(root, "MX").then(function (ans) {
          if (!ans) return null;
          var hosts = [];
          ans.forEach(function (r) {
            if (r.type === 15 && r.data) {
              hosts.push(String(r.data).trim().split(/\s+/).pop()
                .replace(/\.$/, "").toLowerCase());
            }
          });
          return Promise.all(hosts.slice(0, 4).map(function (hn) {
            return SA.websiteIpFor(hn).then(collect)
              .catch(function () {});
          }));
        }).catch(function () {}));
        jobs.push(saDohAnswers(root, "TXT").then(function (ans) {
          if (!ans) return;
          ans.forEach(function (r) {
            if (r.type !== 16 || !r.data) return;
            var txt = String(r.data).replace(/"/g, "");
            var m, re = /ip4:\s*(\d{1,3}(?:\.\d{1,3}){3})/g;
            while ((m = re.exec(txt))) collect(m[1]);
          });
        }).catch(function () {}));
        return Promise.all(jobs);
      }).then(function () {
        return SA.pickOriginIp(ips);
      }).catch(function () { return null; });
  }


  function shieldSvg() {
    var NS = "http://www.w3.org/2000/svg";
    var svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", "26");
    svg.setAttribute("height", "26");
    svg.setAttribute("aria-hidden", "true");
    var paths = [
      ["#fff", "M12 2l8 3v6c0 5-3.5 9.3-8 11-4.5-1.7-8-6-8-11V5l8-3z"],
      ["#c0392b", "M12 4.2l6 2.2v4.9c0 3.9-2.7 7.3-6 8.7-3.3-1.4-6-4.8-6-8.7V6.4l6-2.2z"],
      ["#fff", "M13.2 6.5l-4.9 5.2 2.1 2.1 2.8-3 3.4 4.2 2-1.6-5.4-6.9z"]
    ];
    paths.forEach(function (pd) {
      var p = document.createElementNS(NS, "path");
      p.setAttribute("fill", pd[0]);
      p.setAttribute("d", pd[1]);
      svg.appendChild(p);
    });
    return svg;
  }

  function ensureButton() {
    if (document.getElementById(BTN_ID)) return;
    var btn = document.createElement("button");
    btn.id = BTN_ID;
    btn.title = "Spam Avenger: trace who really sent this email";
    btn.setAttribute("aria-label", btn.title);
    btn.appendChild(shieldSvg());
    btn.addEventListener("click", onShieldClick);
    document.body.appendChild(btn);
  }

  function syncButton() {
    var btn = document.getElementById(BTN_ID);
    if (!btn) return;
    btn.style.display = messageOpen() ? "flex" : "none";
  }


  // Forward-to addresses for phishing intake (industry + government).
  // v1.0.96 (RC02): scam@netcraft.com came off this list under the
  // owner's Netcraft ruling — Netcraft is included in nothing now
  // unless the URL being reported is an IPFS-type URL, and this
  // forward is not one. The IPFS payload lane's Netcraft form
  // button is the one Netcraft surface left.
  var SF_FWD_TO = ["reportphishing@apwg.org", "contact@cisa.dhs.gov"];

  // Opens a Thunderbird compose addressed to the APWG + CISA
  // intake desks, with the full raw source inline. The user reviews
  // the forward and hits Send themselves. Updates the panel button directly.
  function tbForwardPhish() {
    var rb = document.getElementById("sf-fwd-phish");
    function setLabel(t) { if (!rb) return; var lbl = rb.querySelector(".sf-acc-label"); if (lbl) lbl.textContent = t; else rb.textContent = t; }
    var raw = window.__TB_ACTIVE_RAW__ || "";
    if (!raw) { setLabel("No raw source found"); return; }
    var a = window.__TB_ACTIVE_ANALYSIS__ || {};
    var api = typeof browser !== "undefined" ? browser : chrome;
    var cleanRaw = String(raw || "").replace(/\r\n/g, "\n");
    // v1.0.96 (RC01): say so while the compose fills.
    // Thunderbird's beginNew carries the whole raw
    // source, and on a big message it can take a minute
    // or more \u2014 the compose window sits empty and
    // "(Not Responding)" meanwhile, and the owner's
    // 1.0.95 live test nearly force-closed it. The
    // label warns him off closing it until the call
    // resolves; the resolve path below is the
    // completion mark, as before.
    setLabel("Composing\u2026 big messages can take a " +
      "minute or more. The compose window may look " +
      "hung while it fills \u2014 don\u2019t close it.");
    api.runtime.sendMessage({
      kind: "tb_compose", to: SF_FWD_TO.slice(),
      subject: "Fw: " + (a.subject || "Phishing report"),
      body: "Forwarding phishing email with full RFC 822 headers and raw source inline below.\n\nOrigin IP: " + (a.ip || a.originIp || "unknown") + "\n\n---------- Forwarded message (full RFC 822 source) ----------\n" + cleanRaw
    }).then(function () {
      recordLaunched("fwd");
      if (rb) { saBadgeOnElement(rb, "fwd", Date.now(), false); setLabel("Forward addressed — review and hit Send"); setTimeout(function () { setLabel("Forward phish to APWG + CISA"); }, 12000); }
    }).catch(function () {
      setLabel("The compose didn\u2019t open \u2014 " +
        "click to try again");
    });
  }

  // The click on the header's version: ask GitHub for
  // the latest release and report the verdict in the
  // line under the header (v1.0.94, the queued version
  // feature). One check at a time; a failed lookup
  // says so quietly and claims nothing.
  var sfUpdateChecking = false;
  function runUpdateCheck(lineEl) {
    if (sfUpdateChecking) return;
    sfUpdateChecking = true;
    clearEl(lineEl);
    lineEl.textContent = "Checking for updates\u2026";
    function done() { sfUpdateChecking = false; }
    function fail() {
      done();
      lineEl.textContent = "Couldn't check for " +
        "updates just now.";
    }
    var p;
    try {
      p = fetch(SA_RELEASES_API, {
        headers: { "Accept": "application/vnd.github+json" }
      });
    } catch (e) { fail(); return; }
    Promise.resolve(p).then(function (r) {
      if (!r || !r.ok) { fail(); return null; }
      return r.json();
    }).then(function (data) {
      if (!data) return; // fail() already reported
      done();
      var tag = saPickTbReleaseTag(data);
      var verdict = saUpdateVerdict(SF_VERSION, tag);
      var latest = String(tag || "").replace(/^v/i, "");
      clearEl(lineEl);
      if (verdict === "update") {
        lineEl.appendChild(document.createTextNode(
          "Update available: " + latest + " — "));
        lineEl.appendChild(h("a", {
          "href": saStoreUrl(
            (typeof navigator !== "undefined" &&
              navigator.userAgent) || ""),
          "target": "_blank", "rel": "noopener"
        }, "get it from the store"));
        lineEl.appendChild(
          document.createTextNode("."));
      } else if (verdict === "ahead") {
        lineEl.textContent = "This build (" +
          SF_VERSION + ") is ahead of the latest " +
          "release (" + latest + ") — a test build.";
      } else if (verdict === "current") {
        lineEl.textContent = "You're up to date — " +
          SF_VERSION + " is the latest release.";
      } else {
        lineEl.textContent = "Couldn't check for " +
          "updates just now.";
      }
    }, fail);
  }

  // Builds the panel shell and returns its .sf-body element.
  function showPanel() {
    closePanel();
    var wrap = document.createElement("div");
    wrap.id = PANEL_ID;
    var card = h("div", { "class": "sf-card" });
    // v1.0.94: the header is two spans whose text joins
    // to saHeaderText(SA_BUILD_LABEL, SF_VERSION) — the
    // name (carrying the RC tag on a test build) and
    // the version. The version span is the clickable
    // half: it runs the update check, and the answer
    // lands in the line under the header.
    var titleSpan = h("span", null,
      "\uD83D\uDEE1\uFE0F Spam Avenger" +
      (SA_BUILD_LABEL ? " \u00B7 " + SA_BUILD_LABEL : ""));
    var verSpan = h("span", { "class": "sf-ver",
      "role": "button", "title": "Check for updates" },
      SA_BUILD_LABEL ? " (" + SF_VERSION + ")"
        : " \u00B7 " + SF_VERSION);
    var updateLine = h("div",
      { "class": "sf-update-line" });
    verSpan.addEventListener("click", function () {
      runUpdateCheck(updateLine);
    });
    var head = h("div", { "class": "sf-head" },
      h("span", null, titleSpan, verSpan));
    var x = h("button", { "class": "sf-x", "aria-label": "Close" }, "\u2715");
    x.addEventListener("click", closePanel);
    head.appendChild(x);
    var body = h("div", { "class": "sf-body" });
    card.appendChild(head);
    card.appendChild(updateLine);
    card.appendChild(body);
    wrap.appendChild(card);
    document.body.appendChild(wrap);
    return body;
  }

  function closePanel() {
    var p = document.getElementById(PANEL_ID);
    if (p) p.remove();
  }

  function mkRow(label, value, mono) {
    return h("div", { "class": "sf-row" },
      h("span", null, label),
      h("b", mono ? { "class": "sf-mono" } : null, String(value)));
  }

  function renderLoading(body, step) {
    clearEl(body);
    body.appendChild(
      h("div", { "class": "sf-loading" },
        h("div", { "class": "sf-spin" }),
        h("p", null, step || "Working\u2026")));
  }

  // v1.0.64: the accordion factory, ported from Spam Avenger
  // for Outlook v1.2.0 (Michael's design call there, applied
  // here at his Oct 28 order): the panel's tasks render as a
  // stack of full-width toggles with everything collapsed;
  // clicking one expands its panel directly below it, opening
  // another closes the first (strictly one open at a time),
  // and clicking the open section's toggle closes it. A fresh
  // render builds a fresh stack, so a new message always
  // starts all-collapsed with no leftover state. Expanding a
  // section NEVER fires its action — every lane's work stays
  // behind the inner buttons, exactly as before. One exception,
  // Michael's call (2026-10-28): a lane whose section would hold
  // nothing but a button repeating its own title gets an
  // actionRow instead — a lookalike row that fires on click.
  // makeAccordion(stackEl) -> { section(id, toggleClass, label),
  //                             actionRow(id, toggleClass, label, onFire) }
  // label is a string or an array of strings/elements (the PID
  // toggle bolds one word, like its retired fight toggle did).
  function makeAccordion(stack) {
    var currentSection = null;
    // RC11: every section the factory builds is registered
    // here, in creation order — the header paint
    // (saPaintSectionToggles) walks this list at each
    // settle to dress each toggle by what its panel
    // actually holds.
    var sections = [];
    function section(id, toggleClass, label, opts) {
      // v1.0.98 panel cleanup (Michael's ruling, Dec 21
      // 2026, on the RC07 panel: "it looks kind of
      // jumbled and nested and just generally
      // confusing"): lane sections render FLAT — a plain
      // heading, content on the panel face, no accordion
      // chrome, no collapse, no bordered card. The day's
      // piecemeal flattening (Payload, Link host) left
      // the rest of the stack wrapped; this pass unwraps
      // it at once, in both builds, so the panels read
      // the same. The heading keeps the old toggle's id
      // (badge and placement lookups ride it) and the
      // panel keeps its id; setOpen is a no-op kept for
      // callers. Detail/explainer folds inside a lane
      // stay collapsed exactly as they are — they hide
      // words, not buttons.
      //
      // DELIBERATE EXCEPTION (Michael's ruling later on
      // Dec 21 2026, walking the cleaned RC08 panel):
      // the PID section alone is restored as the slate
      // collapsed bar it was before the cleanup — "that
      // should be the slate colored button which got
      // torn out somehow." It is not a report lane; its
      // explainers + Name/Email/ZIP form stay behind
      // the bar until clicked. Do not re-flatten it in
      // a future cleanup pass.
      var parts = Array.isArray(label) ? label : [label];
      if (opts && opts.collapsed) {
        var caret = h("span", { "class": "sf-acc-caret" },
          "\u25B8");
        var tgl = h("button", {
          "class": "sf-acc-toggle " + toggleClass,
          "type": "button", "id": id + "-toggle",
          "aria-expanded": "false",
          "aria-controls": id + "-panel"
        }, caret);
        parts.forEach(function (p) {
          tgl.appendChild(
            typeof p === "string"
              ? document.createTextNode(p) : p);
        });
        var cPanel = h("div", { "class": "sf-acc-panel",
          "id": id + "-panel" });
        cPanel.style.display = "none";
        var cSec = { toggle: tgl, panel: cPanel,
          flat: false, laneHint: toggleClass };
        sections.push(cSec);
        cSec.setOpen = function (open) {
          cPanel.style.display = open ? "" : "none";
          caret.textContent = open ? "\u25BE" : "\u25B8";
          tgl.setAttribute("aria-expanded",
            open ? "true" : "false");
          currentSection = open ? cSec : null;
        };
        tgl.addEventListener("click", function () {
          cSec.setOpen(currentSection !== cSec);
        });
        stack.appendChild(tgl);
        stack.appendChild(cPanel);
        return cSec;
      }
      var head = h("p", {
        "class": "sf-flat-heading", "id": id + "-toggle"
      });
      parts.forEach(function (p) {
        head.appendChild(
          typeof p === "string" ? document.createTextNode(p) : p);
      });
      var panel = h("div", { "class": "sf-flat-panel",
        "id": id + "-panel" });
      var sec = { toggle: head, panel: panel, flat: true,
        laneHint: toggleClass };
      sections.push(sec);
      sec.setOpen = function (open) {};
      stack.appendChild(head);
      stack.appendChild(panel);
      return sec;
    }
    // A lane whose section would hold NOTHING but a button
    // repeating the section's own title doesn't get a
    // section — it gets this lookalike row that FIRES on
    // click. The glyph is \u2197 (opens a page), not the
    // \u25B8 caret, which promises an expansion. The label
    // rides in a .sf-acc-label span so a lane whose label
    // doubles as its status surface (Forward) can rewrite
    // the words without eating the glyph. btnId overrides
    // the button's id for a lane whose machinery looks it
    // up by an established id (Forward: sf-fwd-phish).
    // RC11/RC13: glyphChar "" renders NO glyph — the \u2197
    // is reserved for rows that open a website (a form);
    // a green email row passes "" and never carries one.
    // Default (argument omitted) stays \u2197.
    function actionRow(id, toggleClass, label, onFire, btnId,
        glyphChar) {
      var btn = h("button", {
        "class": "sf-acc-toggle " + toggleClass, "type": "button",
        "id": btnId || (id + "-toggle")
      });
      if (glyphChar !== "") {
        btn.appendChild(h("span", { "class": "sf-acc-caret" },
          glyphChar == null ? "\u2197" : glyphChar));
      }
      var labelEl = h("span", { "class": "sf-acc-label" });
      var parts = Array.isArray(label) ? label : [label];
      parts.forEach(function (p) {
        labelEl.appendChild(
          typeof p === "string" ? document.createTextNode(p) : p);
      });
      btn.appendChild(labelEl);
      btn.addEventListener("click", onFire);
      stack.appendChild(btn);
      return { toggle: btn, labelEl: labelEl };
    }
    return { section: section, actionRow: actionRow,
      sections: sections };
  }

  // RC11/RC12 lane machinery (ported from the original
  // extension): an accordion header's color is a promise
  // about what is INSIDE it — green means the lane sends
  // an email, blue means it opens a form, both kinds
  // inside wear the mixed dress (green fill, 9px blue
  // frame). Sections are painted at settle time from
  // their rendered contents, then the stack regroups
  // into COLOR BLOCKS: greens, blues, mixed, the Blocked
  // lanes group, then the PID divider + PID last. A
  // toggle wearing no lane color (the PID slate) is
  // never repainted. The walk button wears the neutral
  // class, so it never votes.
  function saLaneGroupOf(toggle, unitEls) {
    if (!toggle) return 3;
    if (toggle.id === "sf-sec-pid-toggle") return 9;
    // v1.0.98 (Michael's ruling, Dec 21 2026, walking
    // Gmail RC10): "we've got a green at the top and
    // then five blues and another green and then a
    // blue. So we need to sort again so that the greens
    // are all at the top." A split payload leg ranks by
    // its own button's color, so every green lane
    // button stands above every blue one.
    if ((" " + (toggle.className || "") + " ")
          .indexOf(" sf-lane-leg ") !== -1) {
      var legKind = saSectionKindOf(toggle);
      if (legKind === "green") return 0;
      if (legKind === "blue") return 1;
      return 3;
    }
    // v1.0.98 panel cleanup: a flat section's heading
    // wears no lane color, so its regroup rank comes
    // from what its panel actually holds — the same
    // contents verdict the header paint used to dress
    // the toggle with. The stack sequence (color
    // blocks, stable within a block) is unchanged;
    // only the chrome is gone.
    if ((" " + (toggle.className || "") + " ")
          .indexOf(" sf-flat-heading ") !== -1) {
      var kind = unitEls && unitEls[1]
        ? saSectionKindOf(unitEls[1]) : null;
      if (kind === "green") return 0;
      if (kind === "blue") return 1;
      if (kind === "mixed") return 2;
      return 3;
    }
    var cls = " " + (toggle.className || "") + " ";
    if (cls.indexOf(" sf-acc-mixed ") !== -1) return 2;
    if (cls.indexOf(" sf-btn-green ") !== -1) return 0;
    if (cls.indexOf(" sf-btn-blue ") !== -1) return 1;
    return 3;
  }

  function saSectionKindOf(panel) {
    var hasGreen = false, hasBlue = false;
    function visit(node) {
      if (!node) return;
      var cls = " " + (node.className || "") + " ";
      if (cls.indexOf(" sf-btn-green ") !== -1) hasGreen = true;
      if (cls.indexOf(" sf-btn-blue ") !== -1) hasBlue = true;
      var kids = node.childNodes || [];
      for (var i = 0; i < kids.length; i++) visit(kids[i]);
    }
    visit(panel);
    if (hasGreen && hasBlue) return "mixed";
    if (hasGreen) return "green";
    if (hasBlue) return "blue";
    return null;
  }

  function saPaintSectionToggle(sec) {
    if (!sec || !sec.toggle || !sec.panel) return;
    // v1.0.98 panel cleanup: flat headings are plain
    // text — never painted a lane color.
    if (sec.flat) return;
    var tgl = sec.toggle;
    var cls = " " + (tgl.className || "") + " ";
    var laneColored = cls.indexOf(" sf-btn-green ") !== -1 ||
      cls.indexOf(" sf-btn-blue ") !== -1 ||
      cls.indexOf(" sf-acc-mixed ") !== -1;
    if (!laneColored) return;
    var kind = saSectionKindOf(sec.panel);
    if (!kind) return;
    var tokens = String(tgl.className || "").split(/\s+/)
      .filter(function (t) {
        return !!t && t !== "sf-btn-green" &&
          t !== "sf-btn-blue" && t !== "sf-acc-mixed";
      });
    if (kind === "green") tokens.push("sf-btn-green");
    else if (kind === "blue") tokens.push("sf-btn-blue");
    else tokens.push("sf-btn-green", "sf-acc-mixed");
    tgl.className = tokens.join(" ");
  }

  function saPaintSectionToggles(acc) {
    if (!acc || !acc.sections) return;
    for (var i = 0; i < acc.sections.length; i++) {
      saPaintSectionToggle(acc.sections[i]);
    }
  }

  // v1.0.98 leg splitting (Michael's Dec 21 2026 sort
  // ruling, quoted above): the payload section is the
  // one container whose face mixes green and blue lane
  // buttons (registrar form blue, registrar email
  // green, host form blue), so no section-level rank
  // can put its green above the blues. Each leg — the
  // context nodes that precede a lane button, plus the
  // button's container — is lifted out of its row into
  // the stack as its own regroup unit, ranked by its
  // button's color; greens keep their relative order,
  // blues keep theirs. What stays in the section is
  // the remainder: note-only rows and the urlscan
  // link, all at the bottom above Blocked lanes and
  // the PID bar. Idempotent:
  // a split row is marked, and rows the walk adds
  // later split on the next regroup. A stood-down
  // row's legs are removed by the walk code (they are
  // tagged with the row's domain).
  function saSplitPayloadLegs(stack) {
    var sec = null;
    for (var i = 0; i < stack.childNodes.length; i++) {
      if (stack.childNodes[i].id === "sf-sec-payload") {
        sec = stack.childNodes[i];
        break;
      }
    }
    if (!sec || !sec.querySelectorAll) return;
    function faceLaneButton(node) {
      if (!node || node.nodeType !== 1) return null;
      var btns = node.querySelectorAll
        ? node.querySelectorAll("button") : [];
      for (var j = 0; j < btns.length; j++) {
        var cls = " " + (btns[j].className || "") + " ";
        if (cls.indexOf(" sf-btn-green ") === -1 &&
            cls.indexOf(" sf-btn-blue ") === -1) continue;
        var n = btns[j];
        var inFold = false;
        while (n && n !== node) {
          if ((" " + (n.className || "") + " ")
                .indexOf(" sf-fallback-body ") !== -1) {
            inFold = true;
            break;
          }
          n = n.parentNode;
        }
        if (!inFold) return btns[j];
      }
      return null;
    }
    var rows = sec.querySelectorAll(".sf-payload-row");
    Array.prototype.forEach.call(rows, function (row) {
      if ((" " + (row.className || "") + " ")
            .indexOf(" sf-legs-split ") !== -1) return;
      row.className = (row.className || "") + " sf-legs-split";
      var pending = [];
      var legs = [];
      Array.prototype.slice.call(row.childNodes)
        .forEach(function (kid) {
          if (faceLaneButton(kid)) {
            var leg = document.createElement("div");
            leg.className = "sf-lane-leg";
            leg.setAttribute("data-domain",
              row.getAttribute("data-domain") || "");
            pending.forEach(function (n) {
              leg.appendChild(n);
            });
            pending = [];
            // v1.0.99 panel-diet (Michael, Dec 25 2026
            // 22:41 MST live test): "Site the link
            // points to: <domain>" headings are DELETED
            // from the face — the buttons already name
            // the domain. Only a walked destination
            // carries a heading ("Real destination
            // site: X — report this one", data-heading
            // on its row), repeated on each split leg
            // so the New destination stays labeled
            // after color sorting.
            if (row.getAttribute("data-heading") &&
                !leg.querySelector(".sf-domain-heading")) {
              var legHead = document.createElement("b");
              legHead.className =
                "sf-leg-heading sf-domain-heading";
              if (row.getAttribute("data-new")) {
                var newTag = document.createElement("span");
                newTag.className = "sf-new-tag";
                newTag.textContent = "New";
                legHead.appendChild(newTag);
              }
              legHead.appendChild(document.createTextNode(
                row.getAttribute("data-heading")));
              leg.insertBefore(legHead, leg.firstChild);
            }
            leg.appendChild(kid);
            legs.push(leg);
          } else {
            pending.push(kid);
          }
        });
      // Legs enter the stack at their row's place in
      // the payload sequence — before the first leg of
      // a later row — so a destination the walk stands
      // up where its redirector stood keeps that place
      // in the color blocks (greens and blues each keep
      // their relative order), instead of landing
      // behind rows that were already there.
      var rowOrder = {};
      Array.prototype.forEach.call(
        sec.querySelectorAll(".sf-payload-row"),
        function (r, idx) {
          rowOrder[r.getAttribute("data-domain")] = idx;
        });
      var myOrder = rowOrder[row.getAttribute("data-domain")];
      var insertBefore = sec;
      var existing = stack.querySelectorAll(".sf-lane-leg");
      for (var k = 0; k < existing.length; k++) {
        var other = rowOrder[
          existing[k].getAttribute("data-domain")];
        if (other !== undefined && myOrder !== undefined &&
            other > myOrder) {
          insertBefore = existing[k];
          break;
        }
      }
      legs.forEach(function (leg) {
        stack.insertBefore(leg, insertBefore);
      });
      if (!(row.textContent || "").trim()) {
        row.style.display = "none";
      }
    });
  }

  function saRegroupStack(stack) {
    if (!stack || !stack.childNodes) return;
    try { saSplitPayloadLegs(stack); } catch (e) {}
    var kids = Array.prototype.slice.call(stack.childNodes);
    function hasClass(el, name) {
      return (" " + (el.className || "") + " ")
        .indexOf(" " + name + " ") !== -1;
    }
    var divider = null;
    var units = [];
    var plan = [];
    var current = null;
    kids.forEach(function (kid, i) {
      if (hasClass(kid, "sf-pid-divider")) {
        divider = kid;
        plan.push({ el: kid });
        if (!current || current.els.length > 1) current = null;
        return;
      }
      if (hasClass(kid, "sf-acc-toggle") ||
          hasClass(kid, "sf-flat-heading") ||
          hasClass(kid, "sf-lane-leg")) {
        current = { els: [kid], rank: 0, idx: i };
        units.push(current);
        plan.push({ unit: current });
        return;
      }
      if (current && (hasClass(kid, "sf-acc-panel") ||
                      hasClass(kid, "sf-flat-panel") ||
                      hasClass(kid, "sf-status"))) {
        current.els.push(kid);
        return;
      }
      current = null;
      plan.push({ el: kid });
    });
    if (!units.length) return;
    units.forEach(function (u) {
      u.rank = saLaneGroupOf(u.els[0], u.els);
    });
    var sorted = units.slice().sort(function (x, y) {
      return (x.rank - y.rank) || (x.idx - y.idx);
    });
    var next = 0;
    plan.forEach(function (slot) {
      var els = slot.unit ? sorted[next++].els : [slot.el];
      els.forEach(function (el) { stack.appendChild(el); });
    });
    if (divider) {
      for (var i = 0; i < sorted.length; i++) {
        if (sorted[i].rank === 9) {
          stack.insertBefore(divider, sorted[i].els[0]);
          break;
        }
      }
    }
    // RC08/RC11 tail normalization: the Blocked lanes
    // group is the LAST working section — group, divider,
    // PID unit, in that order, at the very end of the
    // stack. (The "Nothing is sent automatically" footer
    // is a body child, so end-of-stack is exactly the
    // seam above it.)
    var pidUnit = null;
    for (var j = 0; j < sorted.length; j++) {
      if (sorted[j].rank === 9) { pidUnit = sorted[j]; break; }
    }
    if (pidUnit) {
      var blockedGroup = null;
      var now = Array.prototype.slice.call(stack.childNodes);
      for (var k = 0; k < now.length; k++) {
        if (hasClass(now[k], "sf-blocked-group")) {
          blockedGroup = now[k];
          break;
        }
      }
      if (blockedGroup) {
        stack.appendChild(blockedGroup);
        if (divider) stack.appendChild(divider);
        pidUnit.els.forEach(function (el) {
          stack.appendChild(el);
        });
      }
    }
  }

  function renderResult(body, a) {
    clearEl(body);

    // 1.0.94 (port of the original extension's 1.0.89-RC07):
    // the CleanDNS guide's evidence attach needs the
    // FULL original message in the cleandns stash —
    // the panel already holds it (tbLoadMessage read
    // the raw message from Thunderbird to analyze it,
    // and keeps it on the analysis as a.originalText;
    // in Thunderbird the original is natively
    // available, no show-original fetch involved). The
    // cap keeps the stash sane: chrome.storage.local
    // holds the whole pending report, and an original
    // past a million characters is not a stash
    // passenger — it rides as null, and the guide
    // degrades to offering the file in its pane /
    // coaching the attach. Both cleandns payload
    // builds (the Registrar kit's and the payload
    // leg's) take the original from here, so the two
    // doors can never disagree about it.
    var CD_ORIGINAL_MAX = 1000000;
    function cdOriginalText(a) {
      var t = (a && a.originalText) || "";
      if (!t || t.length > CD_ORIGINAL_MAX) return null;
      return t;
    }

    // Public 1.0.72 release (internal build .73): the
    // paste-mode warning (queued-registrar-paste-mode.md
    // item 2) — when a lane's complaint will open in paste
    // mode, its section says so BEFORE the click, next to
    // the button, so the user never discovers paste mode
    // inside the compose. The prediction runs the same fit
    // the click will run (fitGivenComplaint, same account,
    // same complaint object), so the warning and the click
    // can never disagree.
    // v1.0.95 (Gmail interface port, §19): the paste-mode
    // warning is now the STEPS and nothing else. The old
    // element led with a too-long justification sentence
    // — banned by the port spec wherever it appears (the
    // lib's PASTE_MODE_WARNING string is deleted with
    // it). What the reader needs is what to do: three
    // keystrokes and Send. The prediction itself is
    // unchanged and still drives button labels elsewhere.
    var SF_PASTE_STEPS = "Click the button below. In the " +
      "draft that opens, click in the body, press Ctrl+A, " +
      "then Ctrl+V, then click Send.";
    function pasteWarnEl(complaint) {
      var plan = null;
      try {
        plan = window.SpamAvenger.fitGivenComplaint(
          accountIndex(), complaint);
      } catch (e) {}
      if (!plan || plan.mode !== "paste") return null;
      return h("p", { "class": "sf-note sf-paste-warn" },
        SF_PASTE_STEPS);
    }

    // v1.0.36: the info block (meta grid, makeup callout, Red flags)
    // starts collapsed behind a toggle — good info, but it buries the
    // action buttons for a non-technical user. The panel opens focused
    // on the actions; the details are one click away. Every fresh
    // panel starts collapsed (no stored state). Warnings and errors
    // are NEVER placed inside the collapsed area.
    var details = h("div", { "class": "sf-details" });
    details.style.display = "none";
    var toggle = h("button", {
      "class": "sf-details-toggle", "type": "button",
      "aria-expanded": "false"
    }, "Show details \u25B8");
    // Public 1.0.72 release (internal build .73), Michael's
    // call Nov 8 2026: Show details opens with ALL the facts
    // or not at all. The header rows above are in hand now,
    // but the website / link host rows only exist once the
    // domain trace at the bottom of this render settles — so
    // a click that lands while the trace is still running
    // waits on this gate (loading label, button disabled so
    // extra clicks are ignored) and opens complete the moment
    // the trace chain settles. A failed lookup settles the
    // gate too: the details open with the missing fact
    // reading unknown / not published, never half-finished.
    var detailsTraceSettled = false;
    var detailsOpenWaiters = [];
    function settleDetailsTrace() {
      if (detailsTraceSettled) return;
      detailsTraceSettled = true;
      var ws = detailsOpenWaiters;
      detailsOpenWaiters = [];
      ws.forEach(function (fn) { try { fn(); } catch (e) {} });
    }
    function openDetails() {
      details.style.display = "";
      toggle.textContent = "Hide details \u25BE";
      toggle.setAttribute("aria-expanded", "true");
      // The details block sits at the TOP of the scrolling
      // body, but the toggle is pinned and gets clicked from
      // wherever the user has scrolled to — usually the
      // bottom, after working the lanes. Without this, the
      // details open out of view and the click looks like it
      // did nothing (Michael's field find, Nov 8 2026).
      // Opening the details takes the user to them.
      try { body.scrollTop = 0; } catch (e) {}
    }
    function closeDetails() {
      details.style.display = "none";
      toggle.textContent = "Show details \u25B8";
      toggle.setAttribute("aria-expanded", "false");
    }
    toggle.addEventListener("click", function () {
      if (details.style.display !== "none") {
        closeDetails();
        return;
      }
      if (detailsTraceSettled) { openDetails(); return; }
      toggle.disabled = true;
      toggle.textContent = "Loading details\u2026";
      detailsOpenWaiters.push(function () {
        toggle.disabled = false;
        // The panel may have moved on to another message
        // while the trace ran; never pop a stale render's
        // details open.
        if (sfCurrentMsgKey === msgKey) openDetails();
        else closeDetails();
      });
    });
    // v1.0.46: the toggle is PINNED in its own bar between the
    // header and the scrolling .sf-body, not inside the body.
    // Inside the body it scrolled with the content, and (with the
    // old bottom-anchored panel) it jumped up/down on every
    // toggle. Pinned, flipping it changes ONLY the details
    // container's display, its own label, and aria-expanded: no
    // re-render, no scroll reset, nothing above the details
    // block moves. (The panel's top anchor lives in panel.css.)
    var card = body.parentNode;
    if (card) {
      var oldBar = card.querySelector(".sf-togglebar");
      if (oldBar) oldBar.remove();
      card.insertBefore(
        h("div", { "class": "sf-togglebar" }, toggle), body);
    } else {
      body.appendChild(toggle); // fallback: pre-1.0.46 placement
    }
    body.appendChild(details);
    // 1.0.94 (port of the original extension's 1.0.89-RC10
    // ruling): "SPOOFED FROM". When the lib's spoof
    // determination (fromAddressSpoofed — the sending
    // server's registrable domain is not the From
    // domain's, and no aligned DKIM pass vouches for
    // it) says the From was forged, the row is labeled
    // for what it is, and the note under the header
    // rows (below) spells out the split: the Sending
    // IP / Server / Owned by / Abuse contact rows
    // describe the REAL sender's machine, unrelated
    // to the borrowed address. Without the label, the
    // rows read as one identity and the split is easy
    // to miss. The Microsoft tenant case is excepted
    // (its From account is real — the flipped note
    // below owns that case), and a message the
    // determination does not convict keeps the plain
    // "From" label and the standing note, untouched.
    var fromSpoofed = !a.msAccountReport &&
      !!(window.SpamAvenger.fromAddressSpoofed &&
        window.SpamAvenger.fromAddressSpoofed(a));
    details.appendChild(mkRow(
      fromSpoofed ? "Spoofed From" : "From",
      a.from || "unknown"));
    details.appendChild(mkRow("Subject", a.subject || "(no subject)"));
    if (!a.ip) {
      body.appendChild(h("p", { "class": "sf-warn" },
        "Couldn't find the sending server in the headers. " +
        "That happens with mailing lists, forwards, and some bulk senders. " +
        "Nothing to complain to directly \u2014 but the report links below still apply."));
    } else {
      details.appendChild(mkRow("Sending IP", a.ip, true));
      details.appendChild(mkRow("Server", a.host || "unknown"));
      details.appendChild(mkRow("Owned by", a.org || "unknown"));
      // v1.0.68: in the Microsoft tenant-account case, the
      // abuse contact that matters is the phishing desk the
      // Report Abuse lane now targets — not the pool IP's
      // RDAP contact (abuse@microsoft.com) — and the makeup
      // line below is backwards (the From account is real),
      // so the lib builds a flipped note naming the account.
      details.appendChild(mkRow("Abuse contact",
        a.msAccountReport ? "phish@office365.microsoft.com"
                          : (a.abuse ||
                             (sfNetLookupsAllowed
                               ? "not published"
                               : "not checked (lookups off)"))));
      // v1.0.72: the authentication results as ONE statement
      // (lib authSummaryLine) — Michael's wording: the correct
      // technical terms in a plain sentence ("Missing standard
      // SPF, DKIM, and DMARC authentication"), with the term
      // list adapted to whichever mechanisms are actually
      // missing. Shown only when something IS missing; the
      // per-mechanism verdicts ride in the complaint evidence
      // as before.
      var authLine = window.SpamAvenger.authSummaryLine
        ? window.SpamAvenger.authSummaryLine(a.authResults)
        : null;
      if (authLine) {
        details.appendChild(mkRow("Authentication", authLine));
      }
      var detailNote = a.msAccountReport && window.SpamAvenger.msDetailsNote
        ? window.SpamAvenger.msDetailsNote(a) : null;
      // 1.0.94 (RC10 port): on a convicted spoof the
      // note makes the split explicit — the header
      // rows above the note that name a machine
      // (Sending IP, Server, Owned by, Abuse contact)
      // belong to the server that actually sent the
      // message, and none of them has anything to do
      // with the spoofed From address the label now
      // names. The standing one-liner stays for every
      // other message, byte for byte.
      details.appendChild(h("p", { "class": "sf-note" },
        detailNote || (fromSpoofed
          ? 'The "From" address is spoofed. The ' +
            'Sending IP, Server, Owned by and Abuse ' +
            'contact above belong to the server that ' +
            'actually sent this message \u2014 they are ' +
            'unrelated to the spoofed From address.'
          : 'The "From" address is spoofed. The IP is the face underneath.')));
    }
    if (a.flags && a.flags.length) {
      var fw = h("div", { "class": "sf-flags" }, h("b", null, "Red flags"));
      var ul = h("ul");
      a.flags.forEach(function (f) { ul.appendChild(h("li", null, f)); });
      fw.appendChild(ul);
      details.appendChild(fw);
    }
    // Public 1.0.72 release (internal build .73): the
    // sextortion callout (lib detectSextortion flagged the
    // body in analyze) — the one thing a frightened recipient
    // needs to hear, in plain words: it is a mass-mailed
    // ransom bluff, and paying is the only way it works.
    // PLACEMENT CORRECTED Nov 8 2026 (Michael's field note):
    // the callout does NOT live in Show details — a
    // frightened user never expands the toggle, and calming
    // them is the panel's first job. It renders UP FRONT on
    // the body itself, above the legend and every lane, as
    // a standing sf-warn banner (the pink warning family,
    // like the no-contact note in the stack). One home
    // only. The report lanes below are untouched (the FTC
    // lane carries the message — the classifier never sees
    // this flag, so no forward is offered for it).
    if (a.sextortion && a.sextortion.flagged) {
      body.appendChild(h("p", { "class": "sf-warn" },
        "This looks like sextortion: a ransom bluff sent to " +
        "thousands of people. The sender almost certainly " +
        "has no video and no access to your device. " +
        "Don't pay."));
    }
    // Public 1.0.73 release: the own-forward banner on the
    // header-fetch SUCCESS path too (queued-own-forward-
    // catch.md, Nov 21 2026 addendum). The catch built into
    // 1.0.72 only fired when the header fetch FAILED; on the
    // direitodoestado.com.br forward copy the fetch
    // SUCCEEDED, so the panel rendered in full with no sign
    // it was Michael's own APWG/CISA forward rather than
    // the original spam. The verdict runs on the message
    // the panel is anchored to — currentMessageId already
    // prefers a non-self message in a mixed thread, so a
    // banner here means the panel really is sitting on the
    // forward copy. It renders beside the sextortion
    // banner, above every lane; the lanes below stay live
    // (the catch's job was never to block work, only to say
    // plainly which message is open). Detection failure —
    // the forward markers not expanded in the page — shows
    // nothing: the safe direction, per the catch's rule
    // that a false "this is yours" is worse than a miss.
    try {
      var owfEl = messageElById(currentMessageId());
      if (owfEl && ownForwardOnPage(owfEl) &&
          window.SpamAvenger.OWN_FORWARD_BANNER) {
        body.appendChild(h("p",
          { "class": "sf-warn sf-own-forward-banner" },
          window.SpamAvenger.OWN_FORWARD_BANNER));
      }
    } catch (e) {}
    // v1.0.48: which button colors this render actually puts on
    // screen — the legend below is built from these flags, so it
    // never explains a color that isn't there.
    var showGreen = false, showBlue = false;
    // v1.0.64: the task stack — every lane below renders as an
    // accordion section (makeAccordion), in the Outlook order.
    // Status warnings that used to sit between the lanes are
    // appended to the stack directly, never inside a section.
    var stack = h("div", { "class": "sf-stack", "id": "sf-stack" });
    body.appendChild(stack);
    // v1.0.99 panel-clarity (Michael, Dec 25 2026):
    // ONE collapsed high-level summary at the very
    // bottom, after every lane and the walk controls:
    // what the parts of this message are, what the
    // buttons above do, and what has been done in
    // this panel session. High level only — field
    // details stay on the guide pane, per his ruling
    // the same evening. It rebuilds on every regroup,
    // walk outcome, and lane click, so it never
    // describes a stale panel.
    var summaryState = { walked: [], done: [], laneNotes: [] };
    var summaryBody = h("div", { "class": "sf-summary-body" });
    // v1.0.99 panel-clarity-2 (Michael, Dec 25 2026):
    // after a walk he couldn't tell what was newly
    // added to the summary. Lines that weren't in the
    // previous render wear a New tag; the first render
    // seeds the set unmarked.
    var summarySeen = null;
    var summaryNew = {};
    summaryState.markArmed = false;
    // v1.0.99 respin (Michael's Dec 25 2026 22:59 MST
    // live test): ONE details fold at the bottom. The
    // Button colors guide (built later in this render,
    // where the color flags settle) and the Blocked
    // lanes notes fold INTO this summary as headed
    // sub-blocks — no separate accordions on the face.
    // refreshSummary slots them between the summary
    // facts and the urlscan block, which stays very
    // bottom, last.
    var summaryLegendEl = null;
    // v1.0.99 respin (Michael, Dec 25 2026 late live
    // test, mmmgroup specimen): a lane whose face is
    // its button alone (spoofed-domain notice, 12321,
    // the form kits' email door) parks its one
    // recipients line here, in the bottom fold — the
    // heading / goes-to note / draft-preview block
    // that used to stand above those buttons said
    // what the button already says, and the draft
    // itself is readable in the compose it opens.
    function addLaneNote(text) {
      if (!text ||
          summaryState.laneNotes.indexOf(text) !== -1) {
        return;
      }
      summaryState.laneNotes.push(text);
      refreshSummary();
    }
    function refreshSummary() {
      if (!summaryBody) return;
      clearEl(summaryBody);
      var thisRender = [];
      // parent: a sub-block element the line belongs
      // inside (the urlscan Second opinion block);
      // default is the summary body itself.
      function line(text, noMark, parent) {
        thisRender.push(text);
        // v1.0.99 respin (Michael's Dec 25 21:50 MST
        // live test): reference material that lives in
        // the summary permanently (the urlscan block
        // below) never wears a New tag — the delta a
        // walk creates is already marked on the
        // destination heading and its summary line, and
        // re-marking standing explanation read as noise.
        if (noMark) delete summaryNew[text];
        if (!noMark && summaryState.markArmed &&
            summarySeen !== null &&
            summarySeen.indexOf(text) === -1) {
          summaryNew[text] = true;
        }
        var isNew = !!summaryNew[text];
        var p = h("p",
          { "class": "sf-note" +
              (isNew ? " sf-summary-new" : "") });
        if (isNew) {
          p.appendChild(h("span",
            { "class": "sf-new-tag" }, "New"));
        }
        p.appendChild(document.createTextNode(text));
        (parent || summaryBody).appendChild(p);
      }
      // v1.0.99 panel-diet (Michael, Dec 25 2026
      // 22:41 MST): summary purged — no green/blue
      // repeat (the Button colors sub-block below
      // covers it),
      // no network-lookups on/off repeat (the top
      // row shows the state), sender/links trimmed
      // to the shortest factual form, registrar/host
      // and FTC/Safe Browsing/APWG shortened hard,
      // and the urlscan second-opinion block moved
      // to the very bottom, last.
      line("From: " + (a.from || "unknown sender") + "." +
        (a.ip ? " Sent from " + a.ip +
          (a.org ? " (" + a.org + ")" : "") + "." : ""));
      var pds = (a.payloadDomains || []).filter(
        function (pd) { return pd && pd.domain; });
      var linkDoms = pds.filter(function (pd) {
        return !pd.viaRedirect && !pd.redirectsTo;
      }).map(function (pd) { return pd.domain; });
      // v1.0.99 respin (WhatsApp specimen, Dec 26
      // 2026): a walked destination that stood down —
      // benign platform (whatsapp.com) or dressing —
      // is NOT a report target, and the summary must
      // not call it one. Its Blocked lanes note says
      // why; this line names only destinations that
      // actually carry lanes.
      var destDoms = pds.filter(function (pd) {
        if (!pd.viaRedirect || pd.benign) return false;
        try {
          var SAd = window.SpamAvenger;
          if (SAd && SAd.dressingForUrls &&
              SAd.dressingForUrls(
                pd.urls && pd.urls.length
                  ? pd.urls : (pd.url ? [pd.url] : []))) {
            return false;
          }
          if (SAd && SAd.isPopularHost &&
              SAd.isPopularHost(pd.host || pd.domain)) {
            return false;
          }
        } catch (e) {}
        return true;
      }).map(function (pd) { return pd.domain; });
      if (linkDoms.length) {
        line("Links: " +
          linkDoms.slice(0, 5).join(", ") + ".");
      }
      if (destDoms.length) {
        line("The real destination: " +
          destDoms.join(", ") +
          " \u2014 report this one.");
      }
      if (pds.length) {
        line("Registrar sold the name (can suspend " +
          "it); host runs the server (can take the " +
          "site down).", true);
      }
      if (stack.querySelector("#sf-sec-ftc-toggle") ||
          stack.querySelector("#sf-sec-sb-toggle") ||
          stack.querySelector("#sf-fwd-phish")) {
        line("FTC = Federal Trade Commission fraud " +
          "form. Safe Browsing = Google's " +
          "dangerous-sites list. APWG + CISA = " +
          "anti-phishing groups.", true);
      }
      summaryState.laneNotes.forEach(function (t) {
        line(t, true);
      });
      summaryState.walked.forEach(function (t) {
        line("Link check: " + t);
      });
      // v1.0.99 respin (Michael's Dec 25 2026 23:13 MST
      // live test): no nothing-sent line here —
      // it repeated the always-visible footer ("Nothing
      // is sent automatically. You review and send the
      // complaint yourself."). The Done line stays: it
      // carries state the footer doesn't.
      if (summaryState.done.length) {
        line("Done: " +
          summaryState.done.join("; ") + ".");
      }
      // Sub-blocks (respin above): Button colors,
      // then Blocked lanes. Neither wears a New tag —
      // standing reference, like the urlscan block.
      // blockedNotes is declared further down this
      // render; the typeof guard covers the first
      // refresh, which runs before that assignment.
      if (summaryLegendEl) {
        summaryBody.appendChild(summaryLegendEl);
      }
      if (typeof blockedNotes !== "undefined" &&
          blockedNotes && blockedNotes.length) {
        var blockedSub = renderBlockedGroup();
        if (blockedSub) summaryBody.appendChild(blockedSub);
      }
      // urlscan second-opinion block: VERY BOTTOM of
      // the summary, last (panel-diet). One link per
      // payload domain (deduped, walked destination
      // included once the walk lands), same row
      // eligibility as before: covered / furniture /
      // benign / dressing / stood-down redirector
      // rows never carry it. LINK-OUT ONLY: no API
      // submission, no key. Never wears a New tag.
      var scanDoms = [];
      pds.forEach(function (pd) {
        if (pd.coveredBySender || pd.furnitureOnly ||
            pd.benign || pd.redirectsTo) return;
        try {
          var SAx = window.SpamAvenger;
          if (SAx && SAx.dressingForUrls &&
              SAx.dressingForUrls(
                pd.urls && pd.urls.length
                  ? pd.urls : (pd.url ? [pd.url] : []))) {
            return;
          }
          if (SAx && SAx.isPopularHost &&
              SAx.isPopularHost(pd.host || pd.domain)) {
            return;
          }
        } catch (e) {}
        var d = String(pd.domain).toLowerCase();
        if (scanDoms.indexOf(d) === -1) scanDoms.push(d);
      });
      if (scanDoms.length) {
        // v1.0.99 respin (Michael's Dec 25 2026 23:13
        // MST live test): its own headed sub-block,
        // same divider + subhead as Button colors and
        // Blocked lanes — bare, it read as part of the
        // Blocked lanes block above it. The subhead
        // carries "Second opinion", so the sentence
        // drops the prefix. Still very bottom, last.
        var scanSub = h("div",
          { "class": "sf-summary-sub",
            "id": "sf-urlscan-wrap" },
          h("p", { "class": "sf-summary-subhead" },
            "Second opinion"));
        line("urlscan.io archives " +
          "website scans other people ran \u2014 see " +
          "what a site looked like and whether it " +
          "was flagged dangerous. Look-up only; " +
          "sends no report, doesn't visit the site.",
          true, scanSub);
        thisRender.push("urlscan-links:" +
          scanDoms.join(","));
        var scanP = h("p",
          { "class": "sf-note sf-urlscan-links" });
        scanDoms.forEach(function (d, i) {
          if (i) scanP.appendChild(h("br"));
          scanP.appendChild(h("a", {
            href: "https://urlscan.io/search/#domain:" + d,
            target: "_blank", rel: "noopener"
          }, "See past scans of " + d + " \u2197"));
        });
        scanSub.appendChild(scanP);
        summaryBody.appendChild(scanSub);
      }
      summarySeen = thisRender;
    }
    var summaryEl = payloadKitAccordion([summaryBody],
      "summary", "What all this means \u2014 click for details");
    summaryEl.className += " sf-summary";
    body.appendChild(summaryEl);
    stack.addEventListener("click", function (ev) {
      var btn = ev.target && ev.target.closest
        ? ev.target.closest("button") : null;
      if (!btn) return;
      var cls = " " + (btn.className || "") + " ";
      if (cls.indexOf(" sf-btn-green ") === -1 &&
          cls.indexOf(" sf-btn-blue ") === -1) return;
      var label = (btn.textContent || "")
        .replace(/\s+/g, " ").trim()
        .replace(/\u2713.*$/, "").trim();
      if (!label || /^Follow this link/.test(label) ||
          /^Copy for the /.test(label)) return;
      if (summaryState.done.indexOf(label) === -1) {
        summaryState.done.push(label);
      }
      setTimeout(refreshSummary, 0);
    });
    summaryEl.querySelector("button")
      .addEventListener("click", refreshSummary);
    refreshSummary();
    // v1.0.99 (Michael, Dec 24 2026): Cloudflare lanes
    // dedupe by domain across the whole panel — the
    // link-host lane and a payload row fronted by
    // Cloudflare on the same domain render ONE button,
    // and every Cloudflare button names its domain.
    var sfCloudflareDomains = {};
    // v1.0.99 respin (Michael's Dec 25 2026 live test,
    // httpbin specimen): the panel-clarity-2 stand-down
    // never fired in real Thunderbird. renderDomain-
    // TraceSections (the link-host section) runs BEFORE
    // tracePayloadDomains lands, so a.payloadDomains
    // was still empty when it asked whether a payload
    // row covers the link host — rowCovers read false,
    // the link-host AWS button rendered, and the
    // payload row's identical AWS button rendered
    // seconds later. The jsdom pin missed it because
    // its probe stub errored, gate.linkSite never read
    // "live", a.linkHost was never set, and only the
    // payload leg ever rendered. Fix, ported from the
    // Gmail build's claimFormLane: one render-scoped
    // claim keyed by (form lane + registrable domain)
    // across the website / link-host / payload-host
    // form legs. Whichever leg renders first claims
    // the pair; a later leg for the same pair stands
    // down whole — no second button, no email fallback
    // to the same desk. The claim registry lives in
    // this render's closure, so it survives the async
    // gap between the domain-trace render and the
    // payload render. The mail-host form kit is NOT
    // claimed: its evidence accuses the sending IP, a
    // distinct report to the same desk.
    var sfFormClaims = {};
    function claimFormLane(form, domain) {
      var SAx = window.SpamAvenger;
      var d = String(domain || "").toLowerCase();
      if (SAx && SAx.registrableDomain) {
        d = SAx.registrableDomain(d) || d;
      }
      var key = String(form || "") + "|" + d;
      if (!d || sfFormClaims[key]) return null;
      sfFormClaims[key] = true;
      return d;
    }
    function claimCloudflareDomain(domain) {
      var SAx = window.SpamAvenger;
      var d = String(domain || "").toLowerCase();
      if (SAx && SAx.registrableDomain) {
        d = SAx.registrableDomain(d) || d;
      }
      if (!d || sfCloudflareDomains[d]) return null;
      sfCloudflareDomains[d] = true;
      return d;
    }
    function cloudflareBtnLabel(domain) {
      return "Copy evidence & open the Cloudflare abuse form \u2014 " +
        domain;
    }
    // ATN fix (v1.0.93): the network-lookups consent.
    // Lookups are OFF by default: until the user
    // enables them, no RDAP, DNS or site visit fires
    // for this message. Enabling (or turning off)
    // persists the pref and reloads the current
    // message through tbLoadMessage().
    // v1.0.99 panel-diet (Michael, Dec 25 2026 22:41
    // MST): the lookups control shares ONE row with
    // the masking checkbox below — mask left, lookups
    // right — instead of its own line in the stack.
    // OFF: the Enable button rides the row and the
    // opt-in explanation paragraph stays under it
    // (consent copy). ON: just the toggle state on
    // the row, no extra line.
    var prefsRow = h("div", { "class": "sf-mask-row" });
    var netSlot = h("span",
      { "class": "sf-net-control sf-net-optin" });
    prefsRow.appendChild(netSlot);
    body.insertBefore(prefsRow, stack);
    (function () {
      if (!sfNetLookupsAllowed) {
        var offBox = h("div", { "class": "sf-note sf-net-optin" });
        // v1.0.99 respin (Michael, Dec 25 2026): stronger
        // opt-in copy — the point is nothing identifying
        // the user is sent. Detailed destination list
        // (RDAP servers, dns.google, site probe) stays in
        // PRIVACY.md.
        offBox.appendChild(h("p", null,
          "Network lookups are off. Nothing that " +
          "identifies you is ever sent \u2014 not your " +
          "email address, not the message. The spammer " +
          "gets nothing and never learns you reported " +
          // v1.0.99 respin (jargon sweep): "DNS"
          // dropped from the face copy — "public
          // records" covers registries and DNS both;
          // the detailed destination list stays in
          // PRIVACY.md.
          "them. Lookups only check public records " +
          "about the domains involved, and whether " +
          "their sites are live."));
        // v1.0.99 respin (Michael's Dec 25 2026 22:59
        // MST live test): Enable is the call to action
        // and must read as a real button — the top-row
        // merge left it wearing the link-styled
        // .sf-lookup-btn alone. sf-lookup-enable adds
        // the bordered silvery fill back. The ON
        // state's Turn off stays quiet link text.
        var onBtn = h("button",
          { "class": "sf-lookup-btn sf-lookup-enable",
            "type": "button" }, "Enable network lookups");
        onBtn.addEventListener("click", function () {
          // v1.0.98 parity fix: enabling lookups asks
          // for the all-websites grant in the same click
          // (the request needs the user gesture), so the
          // walk and probes the opt-in consents to can
          // actually fetch. Denied or unavailable, the
          // opt-in still lands — RDAP/DNS ride declared
          // hosts — and the gate below stays available.
          saRequestAllUrls(function () {
            saSetNetLookupsPref(true);
            sfNetLookupsAllowed = true;
            if (typeof tbLoadMessage === "function") {
              tbLoadMessage();
            }
          });
        });
        netSlot.appendChild(onBtn);
        body.insertBefore(offBox, stack);
      } else {
        var onLine = h("span", null,
          "Network lookups are on \u2014 ");
        var offBtn = h("button", { "class": "sf-lookup-btn",
          "type": "button" }, "Turn off");
        offBtn.addEventListener("click", function () {
          saSetNetLookupsPref(false);
          sfNetLookupsAllowed = false;
          if (typeof tbLoadMessage === "function") {
            tbLoadMessage();
          }
        });
        onLine.appendChild(offBtn);
        netSlot.appendChild(onLine);
        // v1.0.98 parity fix: lookups on but the
        // all-websites grant missing (every install
        // that opted in before the request existed) —
        // a clicked link's walk would fail silently.
        // One button, Gmail's gate shape:
        // "Allow access to all websites". Granting
        // reloads, so the per-link buttons can fetch.
        saAllUrlsGranted(function (granted) {
          if (granted || !prefsRow.parentNode) return;
          var gate = h("div", { "class": "sf-note sf-perm-gate" });
          gate.appendChild(h("p", null,
            "Spam Avenger needs access to all websites " +
            "to follow this message\u2019s links to " +
            "their real destination. Without it, " +
            "complaints aim at the redirecting domain " +
            "instead of the site behind it."));
          var gateBtn = h("button", { "class": "sf-btn-blue",
            "type": "button" },
            "Allow access to all websites");
          gateBtn.addEventListener("click", function () {
            saRequestAllUrls(function (ok) {
              if (!ok) return;
              if (typeof tbLoadMessage === "function") {
                tbLoadMessage();
              }
            });
          });
          gate.appendChild(gateBtn);
          body.insertBefore(gate, stack);
        });
      }
    })();
    // Reporter masking (v1.0.97, the Gmail build's
    // RC06): the toggle row. It stands with the panel's
    // other preference (the network-lookups slot
    // above); flipping it persists the pref and reloads
    // the current message, the net-lookups toggle's own
    // pattern, so every sample in the panel rebuilds
    // under the new setting. The explainer paragraph
    // under the label is DELETED (Michael's ruling,
    // Dec 21 2026, walking the RC08 panel: "people
    // understand what mask my email address is we
    // don't need that paragraph") — checkbox + label
    // only, not folded, not shortened.
    (function () {
      var box = h("input", {
        type: "checkbox", "class": "sf-mask-box"
      });
      box.checked = sfMaskRecipient !== false;
      prefsRow.insertBefore(h("label",
        { "class": "sf-mask-label" }, box,
        " Mask my email address in report samples"),
        netSlot);
      box.addEventListener("change", function () {
        sfMaskRecipient = box.checked;
        saSetMaskRecipientPref(box.checked);
        try {
          if (window.SpamAvenger &&
              window.SpamAvenger.setMaskRecipientPref) {
            window.SpamAvenger.setMaskRecipientPref(
              box.checked);
          }
        } catch (e) {}
        if (typeof tbLoadMessage === "function") {
          tbLoadMessage();
        }
      });
      // v1.0.98 panel cleanup (Michael's ruling, Dec
      // 21 2026): the masking toggle is a panel-level
      // setting, not a lane — it stands below the
      // header/details block and above the lane stack,
      // never mid-lanes. Panel-diet: it now
      // shares that row with the network-lookups
      // control on the right (prefsRow, above).
    })();
    // Public 1.0.72 release (internal build .73): notes that
    // stand in for a BLOCKED lane are COLLECTED here and shown
    // together under a "Blocked lanes" heading, in the order
    // the lanes would have appeared
    // (queued-blocked-lanes-group.md, Michael's direction
    // Nov 8 2026). In place, an explanation of absence sat
    // mid-stack interrupting the lanes the user can actually
    // run — his field catch: the spoof suppression note
    // rendered between the Forward row and the Link host
    // lane. Now the actionable lanes read clean top to
    // bottom. v1.0.99 respin (Dec 25 2026 22:59 MST): the
    // group is a headed sub-block inside the bottom
    // summary fold, not its own accordion at the end of
    // the stack — one click-for-details at the bottom
    // total. Collected: every placeGateNote output and the
    // mail lane's two labeled sf-warn stand-ins. NOT
    // collected: the sextortion banner (panel top by
    // design), red-flag callouts, send-as hints, status
    // lines, the repeat-offender note — those belong where
    // they already are.
    var blockedNotes = [];
      // RC11/RC12: the settle pass — dress each header
      // by its contents, then regroup the stack into
      // color blocks. The legit bucket is EXEMPT: its
      // classification pass promotes the PID lane on
      // purpose, and that promotion owns the layout.
      function regroupLanes() {
        try { refreshSummary(); } catch (e) {}
        if (a.bucket === "legit") return;
        try { saPaintSectionToggles(acc); } catch (e) {}
        try { saRegroupStack(stack); } catch (e) {}
      }

    var blockedGroupLive = false;
    // v1.0.99 respin (Michael's Dec 25 2026 22:59 MST
    // live test): no Blocked lanes accordion of its
    // own — the notes render as a headed sub-block
    // inside the bottom summary fold (refreshSummary
    // appends what this returns, between Button colors
    // and the urlscan block). The summary fold is the
    // one click-for-details at the bottom.
    function renderBlockedGroup() {
      if (!blockedNotes.length) return null;
      // The subhead never hides an action that is
      // inside: it names the permission ask when a
      // note carrying a permission box (.sf-perm-box)
      // is among the notes; explanations alone get
      // the plain heading.
      var hasAsk = false;
      for (var bi = 0; bi < blockedNotes.length; bi++) {
        var bn = blockedNotes[bi];
        if ((" " + (bn.className || "") + " ")
              .indexOf(" sf-perm-box ") !== -1 ||
            (bn.querySelector &&
             bn.querySelector(".sf-perm-box"))) {
          hasAsk = true;
          break;
        }
      }
      var group = h("div",
        { "class": "sf-blocked-group sf-summary-sub",
          "id": "sf-blocked-group" });
      group.appendChild(h("p",
        { "class": "sf-summary-subhead" },
        hasAsk
          ? "Blocked lanes \u2014 one check needs your " +
            "permission"
          : "Blocked lanes"));
      var bBody = h("div", { "class": "sf-blocked-body",
        "id": "sf-blocked-body" });
      blockedNotes.forEach(function (n) {
        bBody.appendChild(n);
      });
      group.appendChild(bBody);
      return group;
    }
    // v1.0.99 respin (WhatsApp specimen): the WhatsApp
    // truth (lib WHATSAPP_STANDDOWN_NOTE) folds into
    // Blocked lanes ONCE per panel, however many
    // WhatsApp rows the message produces (direct wa.me
    // row + benign whatsapp.com destination + a
    // redirector that lands there). Later WhatsApp
    // rows keep their one compact line, pointing at
    // the full note instead of repeating it. lead is
    // the text between the bold domain and the note
    // (" \u2014 " for the row itself, " redirects to
    // whatsapp.com \u2014 " for a redirector row).
    var whatsappNoteSeen = false;
    function addWhatsAppBlockedNote(domain, lead) {
      var SAw = window.SpamAvenger;
      if (whatsappNoteSeen) {
        addBlockedNote(h("p", { "class": "sf-note" },
          h("b", null, domain),
          (lead || " \u2014 ") +
          "WhatsApp click-to-chat; no complaint " +
          "prepared against WhatsApp (see the WhatsApp " +
          "note above)"));
        return;
      }
      whatsappNoteSeen = true;
      addBlockedNote(h("p", { "class": "sf-note" },
        h("b", null, domain),
        (lead || " \u2014 ") +
        ((SAw && SAw.WHATSAPP_STANDDOWN_NOTE) ||
          "WhatsApp click-to-chat; no complaint " +
          "prepared against WhatsApp.")));
    }
    function isWhatsAppDomain(domain) {
      var SAw = window.SpamAvenger;
      return !!(SAw && SAw.isWhatsAppHost &&
        SAw.isWhatsAppHost(domain || ""));
    }
    // Popularity stand-down fold note (Dec 26 2026):
    // one plain line per popular domain, in Blocked
    // lanes — why no registrar/host complaint stands
    // against it, and which lanes remain.
    function addPopularBlockedNote(domain, lead) {
      addBlockedNote(h("p", { "class": "sf-note" },
        h("b", null, domain),
        (lead || " \u2014 ") +
        "a popular legitimate site. This link abuses " +
        "its service or a page on it, so no registrar " +
        "or host complaint is prepared against it. " +
        "Report the sender instead; the FTC and Safe " +
        "Browsing lanes still apply"));
    }
    function isPopularDomain(domain) {
      var SAp = window.SpamAvenger;
      return !!(SAp && SAp.isPopularHost &&
        SAp.isPopularHost(domain || ""));
    }
    function addBlockedNote(noteEl) {
      blockedNotes.push(noteEl);
      // Mid-render arrivals only collect: the summary
      // rebuild at the end of renderResult picks them
      // up. Later (async) arrivals refresh the summary
      // immediately, so the sub-block never lags the
      // notes it holds.
      if (blockedGroupLive) refreshSummary();
    }
    var acc = makeAccordion(stack);
    // The Google-report button is built inside the
    // big-provider branch below, but its section sits fifth in
    // the stack (after Forward), so the branch hands the button
    // up through this variable.
    var reportPhishBtn = null;
    // v1.0.66: this render's message key for the action-history
    // store, and the per-lane launched-status elements (built by
    // whichever branch renders the lane; the history preset at
    // the bottom of the render fills them in).
    var msgKey = saHistoryKey(a, currentMessageId());
    sfCurrentMsgKey = msgKey;
    // v1.0.72: sightings + gating read the current analysis
    // from here (lane launches happen long after this render
    // returns). The analysis itself leaves an "analyzed"
    // sighting — never counted by the repeat note, which is
    // about REPORTS.
    sfCurrentAnalysis = a;
    saWriteSighting("analyzed", "");
    // Public 1.0.72 release (internal build .73): the
    // send-as hint (queued-send-as-hint.md, Michael's call
    // Nov 8 2026). When the address this spam was sent to
    // differs from the signed-in account's own address,
    // every lane that opens a Thunderbird compose carries one
    // small line naming the address to send as — a fresh
    // compose defaults to the account's default identity,
    // and a complaint should leave from the address that
    // received the spam. The comparison and the fallback
    // (account address unreadable -> custom-domain
    // recipients only) are the lib's sendAsHintFor, fed the
    // address read off this page; the panel never touches
    // the compose's From itself. sendAsHintEl() returns a
    // fresh element per lane (an element can only hang in
    // one place), or null when no hint fires.
    var sendAsAddr = window.SpamAvenger.sendAsHintFor
      ? window.SpamAvenger.sendAsHintFor(a.recipient,
          signedInAccountEmail())
      : null;
    function sendAsHintEl(what) {
      if (!sendAsAddr) return null;
      return h("p", { "class": "sf-fine sf-sendas-hint" },
        window.SpamAvenger.sendAsHintText(sendAsAddr, what));
    }
    // RC14: the send-as note renders exactly ONCE per
    // panel, as the first lane-area child of the stack
    // (under the opt-in slot, above the first lane), when
    // the mismatch applies — and nowhere when it doesn't.
    // Every per-lane copy is gone. The note carries no
    // lane unit, so the regroup holds it at the top.
    var sendAsTopNote = sendAsHintEl();
    if (sendAsTopNote) stack.appendChild(sendAsTopNote);
    // RC14: this render's payload launches, keyed
    // "<domain>|registrar" / "<domain>|host" (email legs)
    // and "<domain>|cloudflare" / "<domain>|netcraft"
    // (form legs, RC16). Render-scoped only — NOT the
    // stored SA_LANES history.
    var payloadLaunched = {};
    // RC17: the website check's DONE receipt — when the
    // sender-site probe RAN under the opt-in and settled
    // with a verdict and no finding, a blocked note with
    // the bold lead "Website check \u2014 done." plus the
    // lib's one outcome sentence (SA.websiteCheckReceipt
    // grades it; a finding always wins and returns no
    // receipt). It lives in the blockedNotes collector,
    // so it persists for the life of this render; the
    // flag + class scan guard against printing twice.
    var websiteCheckDoneShown = false;
    function addWebsiteCheckDone() {
      if (websiteCheckDoneShown) return;
      var SA = window.SpamAvenger;
      if (!SA || !SA.websiteCheckReceipt) return;
      var outcome = SA.websiteCheckReceipt(a);
      if (!outcome) return;
      for (var wi = 0; wi < blockedNotes.length; wi++) {
        if ((" " + (blockedNotes[wi].className || "") + " ")
            .indexOf(" sf-probe-done ") !== -1) {
          websiteCheckDoneShown = true;
          return;
        }
      }
      websiteCheckDoneShown = true;
      addBlockedNote(h("p",
        { "class": "sf-note sf-probe-done" },
        h("b", null, "Website check \u2014 done."), " " +
        outcome));
    }
    // v1.0.72: repeat-offender note. Prior REPORTS of this
    // sender (same origin IP first, From domain as fallback —
    // lib matchReports) put an encouragement line at the top
    // of the stack and a prior-report section into the drafted
    // complaints (a.priorReports, read by the lib builders).
    // The mail complaint is already built by investigate(), so
    // when priors exist it is rebuilt here and the textarea
    // re-filled; the website / registrar / link complaints are
    // built later in the trace, after this has landed, and
    // pick the section up on their own. Async and best-effort:
    // no priors (or no storage) leaves the panel exactly as it
    // rendered. The wording is Michael's: it leads with "Your
    // last report of this sender was on <date>." and scales
    // with the count — never "still sending".
    saLoadSightings(function (list) {
      var SA = window.SpamAvenger;
      if (!SA || !SA.matchReports || sfCurrentMsgKey !== msgKey) {
        return;
      }
      var m = SA.matchReports(list, a.ip, a.senderDomain);
      if (!m || !m.count) return;
      a.priorReports = m;
      if (a.complaint) {
        var nc = SA.buildComplaint(a);
        if (nc) a.complaint = nc;
      }
      var note = SA.repeatPanelNote ? SA.repeatPanelNote(m) : null;
      if (note) {
        stack.insertBefore(
          h("p", { "class": "sf-note sf-repeat-note" }, note),
          stack.firstChild);
      }
    });
    var complaintStatusEl = null, googleStatusEl = null;
    // v1.0.66-test2: badge targets for this render — each lane
    // registers the element of its OUTER, always-visible control
    // (section toggle or action-row button) as it renders:
    // badgeTargets[lane] = { el }. applyLaunchedBadge reads the
    // registry AT CALL TIME, never a snapshot: the history-load
    // callback at the bottom of this render fires asynchronously
    // (chrome.storage callbacks always do), by which point the
    // synchronous remainder of the render has completed the
    // registry.
    // v1.0.66-test4: the PID lane IS in this registry, but its
    // registered target — the blue section toggle — carries
    // only a DISPLAY-ONLY MIRROR of the badge that lives on the
    // green Open-in-Thunderbird button inside the section. History:
    // test3 (Michael's call) took the badge off the toggle
    // entirely, leaving it on the green button alone; test4
    // (his follow-up call, same day) restores it on the toggle
    // as a mirror, so a collapsed PID section still shows at a
    // glance that the lane was launched. The single source of
    // truth stays the saActionHistory record: the toggle badge
    // is always applied from the same stored timestamp (or the
    // same click-moment value) as the button badge — never an
    // independently computed time — and the toggle still never
    // RECORDS anything (see the pid section below). The green
    // button is built asynchronously by the demand step, so it
    // presets its own badge (and re-mirrors the toggle) there;
    // see renderDemandStep below.
    // v1.0.66-test5: the COMPLAINT lane follows the same
    // button-plus-mirror shape as PID (Michael's call after the
    // test4 live test): its badge lives on the inner action
    // button itself — the form kit's "Copy evidence & open the
    // form" button or the email lane's "Open in Thunderbird" button —
    // and the section toggle carries the mirror. So complaint
    // registers TWO targets ({ els: [toggle, button] } below);
    // every other lane keeps the single-target { el } shape.
    // Both complaint elements are built synchronously in this
    // render, before the history-load callback fires, so the
    // callback presets both from the one stored timestamp; the
    // in-session click applies one shared `now` to both.
    // Public 1.0.72 release (internal build .73): website and
    // registrar join the two-target shape — Michael's field
    // catch on the vitluma.fun panel (Nov 8 2026): the
    // registrar section toggle showed "✓ 6:52 PM" while the
    // "Open in Thunderbird" button inside the section showed
    // nothing, so the button he actually clicked looked
    // unlaunched. Their entries are { els: [toggle, button] }
    // like complaint's, in both their shapes (email lane and
    // form kit), and their buttons carry .sf-btn-label spans
    // so the paste/copy label swaps can't eat the badge. The
    // trace render's own async preset (below) and the history
    // callback both walk the els array, so a return visit
    // stamps both controls from the stored timestamp. The
    // link host lane joins the same two-target shape later
    // the same evening, on its own field catch (its toggle
    // and its "Open in Thunderbird" button both stayed unstamped
    // after a launch — it was never in SA_LANES at all, and
    // recorded only a sighting).
    var badgeTargets = {};
    // Public 1.0.72 release (internal build .73): the mail
    // lane's paste-mode warning element (queued-registrar-
    // paste-mode.md item 2), refreshed by refreshMailPasteWarn
    // below — once when the section builds, and again from
    // the sightings callback above whenever a prior-report
    // rebuild replaces a.complaint (a longer rebuilt body can
    // flip the fit to paste mode after the section rendered).
    var mailPasteWarnEl = null;
    function refreshMailPasteWarn() {
      if (!mailPasteWarnEl) return;
      var plan = null;
      try {
        plan = window.SpamAvenger.fitForCompose(accountIndex(), a);
      } catch (e) {}
      var paste = !!(plan && plan.mode === "paste");
      mailPasteWarnEl.style.display = paste ? "" : "none";
      if (paste) {
        // v1.0.95 (§19): steps only — the too-long
        // justification is deleted everywhere it
        // appeared.
        mailPasteWarnEl.textContent = SF_PASTE_STEPS;
      }
    }
    function applyLaunchedBadge(lane, ts, already) {
      var t = badgeTargets[lane];
      if (!t) return;
      var els = t.els || (t.el ? [t.el] : []);
      for (var i = 0; i < els.length; i++) {
        saBadgeOnElement(els[i], lane, ts, already);
      }
    }
    if (a.complaint) {
      var c = a.complaint;
      // Form lanes first (v1.0.64, Michael's call 2026-10-28):
      // hyperscaler clouds and OVHcloud act only on reports sent
      // through their own abuse form — building the email anyway
      // just hands the desk its deflection excuse ("use our
      // form"), so those panels get the FORM KIT instead: the
      // prepared evidence block plus one button that copies the
      // evidence and opens the form. No email text, no Open-in-Thunderbird, no hint chip —
      // the section IS the guidance. Detection is unchanged:
      // the lib's a.hyperscaler flag, and the v1.0.27 OVH match
      // on the abuse contact/org. The hyperscaler check runs
      // first and wins if both ever fire (impossible in
      // practice — the networks are disjoint).
      var formLane = null;
      // v1.0.67: the Microsoft tenant-account case (a.msAccountReport,
      // set by lib/analyze.js) stays in THIS email lane — its
      // complaint already targets phish@office365.microsoft.com
      // about the account. It must never be diverted to the Azure
      // form kit: a protection-pool IP's RDAP can read as a
      // Microsoft/MSFT block, but this is a mailbox tenant
      // account, not a rented Azure VM.
      if (a.msAccountReport) {
        formLane = null;
      } else if (a.hyperscaler && HYPER_FORM_HINTS[a.hyperscaler]) {
        formLane = HYPER_FORM_HINTS[a.hyperscaler];
      } else if (/ovh/i.test(c.to + " " + (a.org || ""))) {
        formLane = OVH_FORM_HINT;
      }
      if (formLane) {
        // v1.0.98 parity fix (Michael's live test, Dec
        // 21 2026): the GOOGLE kit takes the Gmail
        // build's shape — the lane's face is the guided
        // action itself, one blue row that copies the
        // form evidence and opens the Google Cloud
        // abuse form, and the by-hand kit built below
        // is attached nowhere. This build kept the
        // section shape for Google ("the Google kit
        // renders inline like every other lane"), so
        // Michael's panel carried the "Abuse report
        // \u2014 use their form" heading and its Report
        // details fold where Gmail's button stands
        // alone: "a whole bunch of crap in it that I
        // don't think we want." The evidence still
        // travels — the row copies buildFormEvidence
        // and stashes the same guide payload the kit
        // button stashed. Every other form lane keeps
        // the section + fold shape, as Gmail's does.
        var gcpGuided = formLane === HYPER_FORM_HINTS.google;
        var kitSec = null;
        if (gcpGuided) {
          var gcpRow = acc.actionRow("sf-sec-complaint",
            "sf-btn-blue",
            "Copy evidence & open the " + formLane.label +
              " abuse form",
            function () {
              var evidence =
                window.SpamAvenger.buildFormEvidence(a) || "";
              saCopyLabel(gcpRow.labelEl, evidence,
                "Copied! The form is open \u2014 paste into its " +
                  "details field (Ctrl+V or right-click \u2192 Paste)",
                "The form is open \u2014 the evidence " +
                  "didn\u2019t copy; click again to re-copy");
              stashThenOpen(formLane.url, function () {}, null, {
                description: (window.SpamAvenger.buildFormFieldEvidence && window.SpamAvenger.buildFormFieldEvidence(a, "description")) || "",
                comments: (window.SpamAvenger.buildFormFieldEvidence && window.SpamAvenger.buildFormFieldEvidence(a, "description")) || "",
                evidence: evidence,
                urls: (a.urls || []).slice(0, 10).map(function (u) { return String(u); }),
                date: a.date || "",
                headers: (window.SpamAvenger.buildFormFieldEvidence && window.SpamAvenger.buildFormFieldEvidence(a, "headersBody")) || ""
              })({});
              recordLaunched("complaint");
              applyLaunchedBadge("complaint", Date.now());
            });
          badgeTargets.complaint = { els: [gcpRow.toggle] };
          showBlue = true;
        } else {
          kitSec = acc.section("sf-sec-complaint", "sf-btn-blue",
            "Abuse report \u2014 use their form");
          // v1.0.66-test5: els[0] is the toggle (the mirror);
          // the form button itself is pushed in below, the
          // moment it exists — both are badged together.
          badgeTargets.complaint = { els: [kitSec.toggle] };
        }
        var kw = h("div", { "class": "sf-complaint" });
        // 1.0.94 (port of the original extension's 1.0.89-RC14
        // clutter pass): the kit's material — fact,
        // instruction note, evidence heading + box, form
        // link, per-field steps, email-fallback block —
        // collects into kitNodes as it is built and
        // lands in ONE collapsed "Report details"
        // disclosure ahead of the button's actions row;
        // the section's face is its heading + the
        // copy-and-open button. (The original extension gates
        // this on its Google guided row, which has no
        // counterpart here — in this panel the Google
        // kit renders inline like every other lane, so
        // it collapses like every other lane.) Content
        // byte-untouched; Alibaba's provisional guide
        // wording stays provisional.
        var kitNodes = [];
        // v1.0.65 (Michael's edit, 2026-10-28): the note tells
        // Joe ONLY what he has to do — details are copied to
        // the clipboard, paste with Ctrl+V or right-click, plus
        // the lane's service pick where there is one. The old
        // copy justified the lane (deflection policy, why no
        // email) — "full of shit no Joe user gives a shit
        // about," his words, and he's right: it's gone.
        // v1.0.69: a lane can still carry ONE factual line
        // (azure's `fact`: the form is where a case gets
        // opened) — information Michael explicitly asked for,
        // rendered above the instruction note. It is a fact,
        // not the old justification copy.
        if (formLane.fact) {
          kitNodes.push(h("p", { "class": "sf-note" }, formLane.fact));
        }
        kitNodes.push(h("p", { "class": "sf-note" },
          "Your report details are in the box below. The " +
          "button copies them to your clipboard and opens the " +
          formLane.label + " abuse form. " +
          (formLane.pick ? formLane.pick + " " : "") +
          "On the form, paste into the details field \u2014 " +
          "Ctrl+V, or right-click and choose Paste \u2014 then " +
          "submit the form."));
        kitNodes.push(h("b", null,
          "Form evidence \u2014 paste into the " + formLane.label +
          " abuse form"));
        var eta = h("textarea", { id: "sf-evidence-text" });
        eta.readOnly = true;
        // The box holds the standard form block (lib
        // buildFormEvidence) for every form lane. (v1.0.69
        // filled azure's box with the complaint-mirroring
        // block; since v1.0.70 that block rides as azure's
        // "Additional information" step slice instead — the
        // MSRC form's 15,000-character box is its real home.)
        eta.value = window.SpamAvenger.buildFormEvidence(a) || "";
        kitNodes.push(eta);
        // Lanes flagged `showLink` (azure): the form link
        // itself, shown as a link under the box — the exact
        // parameterized MSRC URL from the table, not just a
        // button's side effect. (v1.0.69 tied this to the
        // retired `details` flag; the link stays, the flag
        // is its own now.)
        if (formLane.showLink) {
          kitNodes.push(h("p", { "class": "sf-fine" },
            "Abuse form: ",
            h("a", { href: formLane.url, target: "_blank",
              rel: "noopener" }, formLane.linkText)));
        }
        // v1.0.64 (Michael's call, 2026-10-28, after his live
        // test): ONE button does the whole lane — it copies the
        // evidence to the clipboard, then opens the form, so the
        // user's only job on the form is Ctrl+V. (The Copy button
        // cut from the email lane stays cut: there, Open in
        // Thunderbird does the work. Here the lane IS copy-and-paste,
        // so the copy earns its place — folded into this button.)
        // v1.0.66-test5: the button's label lives in its OWN
        // span (.sf-btn-label) and the badge rides as a SIBLING
        // span — the click handler below rewrites the label for
        // its "Copied!…" confirmation, and a whole-button
        // textContent write would wipe a badge child (and a
        // captured "original label" would bake badge text into
        // the restore string). Same arrangement the actionRow's
        // .sf-acc-label uses for Forward. The visible label —
        // and the swap/restore texts — are unchanged.
        var formBtnLabel = h("span", { "class": "sf-btn-label" },
          "Copy evidence & open the " + formLane.label + " abuse form");
        var formBtn = h("button", { id: "sf-open-abuse-form",
          "class": "sf-btn-blue", "type": "button" }, formBtnLabel);
        if (!gcpGuided) badgeTargets.complaint.els.push(formBtn);
        showBlue = true; // the form button is a blue control
        formBtn.addEventListener("click", function () {
          saCopyLabel(formBtnLabel, eta.value,
            "Copied! The form is open \u2014 paste into its details field (Ctrl+V or right-click \u2192 Paste)",
            "The form is open \u2014 the evidence didn\u2019t copy; click again to re-copy");
          // v1.0.88: the AWS lane also stashes the case
          // first, so reportfill.js can fill the wizard's
          // details step on support.aws.amazon.com (the
          // GoDaddy / nameabuse treatment), through the
          // same stashThenOpen handoff those lanes use.
          // The payload is the walked form's own slices:
          // the complete header and body for the big box,
          // the message's links for the optional URL box
          // (v1.0.90: the list rides along and reportfill
          // picks the first non-image, non-tracker one —
          // urls[0] here was an image-tracker proxy on
          // the owner's live walk), and the short facts
          // narrative for Comments. The lane argument
          // stays null — this handler records the launch
          // itself, below. Every other lane opens
          // immediately, as before.
          if (formLane === HYPER_FORM_HINTS.aws) {
            stashThenOpen(formLane.url, function () {}, null, {
              aws: {
                headerBody: window.SpamAvenger
                  .buildFormFieldEvidence(a, "headersBody") || "",
                urls: (a.urls || []).slice(0, 10)
                  .map(function (u) { return String(u); }),
                comments: window.SpamAvenger
                  .buildFormFieldEvidence(a, "description") || ""
              }
            })({});
          } else {
            stashThenOpen(formLane.url, function () {}, null, {
              description: (window.SpamAvenger.buildFormFieldEvidence && window.SpamAvenger.buildFormFieldEvidence(a, "description")) || "",
              comments: (window.SpamAvenger.buildFormFieldEvidence && window.SpamAvenger.buildFormFieldEvidence(a, "description")) || "",
              evidence: eta.value || "",
              urls: (a.urls || []).slice(0, 10).map(function (u) { return String(u); }),
              date: a.date || "",
              headers: (window.SpamAvenger.buildFormFieldEvidence && window.SpamAvenger.buildFormFieldEvidence(a, "headersBody")) || ""
            })({});
          }
          // v1.0.66: the form-kit lane IS the complaint lane for
          // these hosts — the evidence was copied and the form
          // opened, so record the launch.
          recordLaunched("complaint");
          // v1.0.66-test5: ONE `now` for the status line and
          // BOTH badges — this button and its mirror on the
          // section toggle — so the two can never disagree.
          // The badge span is a sibling of the label span, so
          // it rides through the "Copied!…" swap above and is
          // still there when the label restores 6s later. The
          // trigger is THIS inner button's click, never the
          // toggle's own expand/collapse click.
          var now = Date.now();
          applyLaunchedBadge("complaint", now);
        });
        // v1.0.70: the copy-only "Copy the details for the
        // form" button azure carried in v1.0.69 is retired
        // with the single-block kit it served — the per-field
        // steps below each carry their own copy button now.
        var kitActions = h("div", { "class": "sf-actions" });
        kitActions.appendChild(formBtn);
        kw.appendChild(kitActions);
        // v1.0.69 (combined): per-field steps for the forms
        // whose boxes each want a different slice of the
        // evidence (the lane entry's `fields` list). Michael's
        // rule from the Azure test, generalized: don't just
        // point at the form, hand over what goes in each box.
        // Each step names the form's box, says the one thing
        // Joe has to do with it, and — when the box takes a
        // paste — shows that field's slice in its own box
        // with its own Copy button. The copy buttons are
        // copy-only: no form open, no launched record (nothing
        // is filed until Joe submits the form himself). Steps
        // whose slice can't be built (no URLs for a URL box,
        // no date that parses) are skipped outright rather
        // than shown empty. All four lanes declare `fields`
        // since v1.0.70, azure included.
        if (formLane.fields && formLane.fields.length) {
          var fwrap = h("div", { "class": "sf-form-fields" });
          fwrap.appendChild(h("b", null,
            "Filling in the " + formLane.label +
            " form, field by field"));
          if (formLane.fieldsIntro) {
            fwrap.appendChild(h("p", { "class": "sf-note" },
              formLane.fieldsIntro));
          }
          formLane.fields.forEach(function (fld) {
            var fTxt = fld.copy
              ? window.SpamAvenger.buildFormFieldEvidence(a, fld.copy)
              : null;
            if (fld.copy && !fTxt) return; // no slice, no step
            var fBlock = h("div", { "class": "sf-form-field" });
            fBlock.appendChild(h("b", null,
              "For the form\u2019s \u201C" + fld.box +
              "\u201D field"));
            if (fld.help) {
              fBlock.appendChild(h("p", { "class": "sf-fine" },
                fld.help));
            }
            if (fld.copy) {
              var fTa = h("textarea", {});
              fTa.readOnly = true;
              fTa.value = fTxt;
              fBlock.appendChild(fTa);
              var fBtn = h("button", { "class": "sf-btn-blue",
                "type": "button" },
                "Copy for the " + fld.box + " field");
              fBtn.addEventListener("click", function () {
                saCopyLabel(fBtn, fTa.value,
                  "Copied! Paste it into the form\u2019s " +
                    fld.box + " field (Ctrl+V or right-click " +
                    "\u2192 Paste)",
                  "Copy failed \u2014 select the box above and copy it (Ctrl+C)");
              });
              fBlock.appendChild(fBtn);
            }
            fwrap.appendChild(fBlock);
          });
          kitNodes.push(fwrap);
        }
        // v1.0.74 (queued-aws-email-lane.md, Michael's call
        // Nov 23 2026): the email door, for the one form
        // lane whose desk reads email — AWS Trust & Safety
        // (see the hint's emailTo note). Only a lane
        // carrying emailTo grows this block; the form kit
        // above it is untouched. v1.0.80: a second lane
        // carries emailTo — Alibaba Cloud (its docs list
        // the address as a reporting method and its desk
        // demonstrably reads it).
        // The shape is the registrar email lane's: one
        // green Open-in-Thunderbird button (the paste-mode
        // warning rides only in paste mode). The complaint is
        // RETARGETED: the lane's own object (c) is addressed
        // to whatever abuse contact the RDAP named, and
        // this one must land on the Trust & Safety desk the
        // hint names — same subject, same body, new To. The
        // click runs fitGivenComplaint against the retargeted
        // object (the fit the wired lanes use) and records
        // a launch of this section's own lane, badged and
        // status-lined exactly like the form button's click.
        if (formLane.emailTo) {
          var awsMail = { to: formLane.emailTo,
            subject: c.subject, body: c.body };
          // v1.0.99 respin (Michael, Dec 25 2026 late
          // live test): the door's face is its button
          // alone — the "Or email it instead" heading
          // and the goes-to note above it said what the
          // button says (the draft preview box was
          // already unrendered). Who it goes to is one
          // line in the bottom fold; the draft itself
          // is readable in the compose. The lane
          // entries' emailHeading/emailNote strings
          // retire with the block.
          addLaneNote("The email door sends the same " +
            "report to " + formLane.label + " at " +
            formLane.emailTo + ".");
          var emNodes = [];
          var emBtnLabel = h("span",
            { "class": "sf-btn-label" },
            "Email " + formLane.label +
            " \u2014 open in Thunderbird, just click Send");
          var emBtn = h("button",
            { id: "sf-aws-email-compose",
              "class": "sf-btn-green" }, emBtnLabel);
          badgeTargets.complaint.els.push(emBtn);
          showGreen = true; // Open in Thunderbird (the email door)
          var emPaste = pasteWarnEl(awsMail);
          if (emPaste) emNodes.push(emPaste);
          emNodes.push(
            h("div", { "class": "sf-actions" }, emBtn));
          // v1.0.99 panel-clarity: the email door is an
          // action, so it stands on the face under the
          // form button; only the kit's detail material
          // leaves the panel (guide pane's job now).
          emNodes.forEach(function (n) {
            kw.appendChild(n);
          });
          emBtn.addEventListener("click", function () {
            var plan = window.SpamAvenger.fitGivenComplaint(
              accountIndex(), awsMail);
            if (!plan) return;
            if (plan.mode === "paste") {
              saCopyLabel(emBtnLabel, plan.complaint.body,
                "Copied! Paste into the email (Ctrl+V), then Send",
                "Copy failed \u2014 click again to re-copy, then paste (Ctrl+V)");
            }
            window.open(plan.url, "_blank", "noopener");
            recordLaunched("complaint");
            var now = Date.now();
            applyLaunchedBadge("complaint", now);
          });
        }
        // 1.0.94 (RC14 port): the collected kit
        // material lands in ONE collapsed disclosure
        // ahead of the button's actions row — the
        // section's face is its heading + the button.
        // v1.0.98 parity fix: for Google the built kit
        // is attached nowhere (the guided row above is
        // the whole lane, Gmail's RC07 shape); every
        // other lane lands in its section panel with
        // the kit material in the one collapsed Report
        // details disclosure, as before.
        if (!gcpGuided) {
          // v1.0.99 panel-clarity (Michael's ruling,
          // Dec 25 2026: "Anything that needs details
          // goes on a kit it goes on the guide panel"):
          // the kit's "Report details" accordion no
          // longer renders on the main panel — the
          // field-by-field guide is the guide pane's
          // job on the form itself, and eta stays the
          // button's copy source, unrendered (the
          // website/payload kits' Dec 21 shape).
          kitSec.panel.appendChild(kw);
        }
      } else {
      // RC13: the complaint EMAIL lane is a flat one-click
      // green row now, not an accordion. The fact rows, the
      // Microsoft-account explainer note, the draft preview
      // box, and the standing paste warning are gone (the
      // click-time label swap still signals paste mode);
      // the row itself is the button and the launched
      // badge rides it. RC15: no launched status line —
      // the chip is the whole record.
      var compRow = acc.actionRow("sf-sec-complaint",
        "sf-btn-green",
        "Abuse complaint \u2014 open in Thunderbird, just click Send",
        function () {
          var plan = window.SpamAvenger.fitForCompose(
            accountIndex(), a);
          if (!plan) return;
          if (plan.mode === "paste") {
            saCopyLabel(compRow.labelEl, plan.complaint.body,
              "Copied! Paste into the email (Ctrl+V), then Send",
              "Copy failed \u2014 click again to re-copy, then paste (Ctrl+V)");
          }
          var composeP = window.open(plan.url, "_blank", "noopener");
          // v1.0.96 (RC01): on the compose path the
          // window.open above hands back the background's
          // beginNew promise (see the override) — a big
          // complaint body fills slowly and the compose
          // window can look hung meanwhile. Show the
          // Composing status on the row and mark the
          // launch only when the fill completes, so the
          // \u2713 badge means what it says. The paste
          // path keeps its immediate badge, as do any
          // lanes that hand back no promise.
          if (composeP && typeof composeP.then === "function" &&
              plan.mode !== "paste") {
            var compLabelEl = compRow.labelEl;
            var compLabelOrig = compLabelEl.textContent;
            compLabelEl.textContent =
              "Composing\u2026 big messages can take a " +
              "minute or more. The compose window may " +
              "look hung while it fills \u2014 don\u2019t " +
              "close it.";
            composeP.then(function () {
              recordLaunched("complaint");
              applyLaunchedBadge("complaint", Date.now());
              compLabelEl.textContent = compLabelOrig;
            }, function () {
              compLabelEl.textContent = compLabelOrig;
            });
          } else {
            recordLaunched("complaint");
            var now = Date.now();
            applyLaunchedBadge("complaint", now);
          }
        }, "sf-compose", "");
      badgeTargets.complaint = { el: compRow.toggle };
      showGreen = true; // Open in Thunderbird
      }
    } else if (a.ip && !a.skipComplaint) {
      // Public 1.0.72 release (internal build .73): this
      // warning is the abuse complaint lane's stand-in, so
      // it opens with the lane's name in bold like every
      // lane stand-in note (see placeGateNote) — the wording
      // after the label is unchanged. And like every
      // stand-in it is COLLECTED into the Blocked lanes
      // group at the bottom of the stack (see
      // addBlockedNote), not appended where the lane would
      // have rendered.
      // Public 1.0.73 release (queued-abuse-note-sb-
      // reference.md): the Safe Browsing pointer sentence
      // rides in its own span. Whether the SB lane will
      // actually be on the panel isn't known at this first
      // pass (the lane's final gating verdict lands in
      // applyClassification), so the sentence is provisional:
      // the final pass removes the span when no SB lane is
      // visible, leaving the contact fact standing alone —
      // a blocked note must never point at a lane that
      // isn't there.
      addBlockedNote(h("p", { "class": "sf-warn" },
        h("b", null, "Abuse complaint:"), " " +
        "No published abuse contact for this IP. ",
        h("span", { "class": "sf-abuse-sb-fallback" },
          "Report the links below via Google Safe Browsing instead.")));
    } else if (a.skipComplaint) {
      addBlockedNote(h("p", { "class": "sf-warn" },
        h("b", null, "Abuse complaint:"), " " +
        (a.providerAdvice ||
        ("This came from a big mailbox provider\u2019s own servers \u2014 " +
         "no complaint generated (it would hit the wrong target)."))));
      if (a.reportToGoogle) {
        var rb = h("button", { id: "sf-report-phish",
          "class": "sf-btn-green" }, "Report phishing to Google");
        showGreen = true;
        rb.addEventListener("click", function () {
          // Already-reported messages show a "You reported this message
          // as phishing" notice instead of the report dialog.
          if ((document.body.textContent || "").indexOf(
                "reported this message as phishing") !== -1) {
            markAlreadyReported();
            return;
          }
          rb.disabled = true;
          tbApi.runtime.sendMessage({
            kind: "tb_compose",
            to: "reportphishing@google.com",
            subject: "Phishing report: " + (a.subject || ""),
            body: "Reporting phishing message sent via Google infrastructure.\n\nOrigin IP: " + (a.ip || a.originIp || "unknown"),
            attachRawEml: window.__TB_ACTIVE_RAW__ || "",
            emlFilename: "phishing-evidence.eml"
          }).then(function () {
            recordLaunched("google");
            if (googleStatusEl) {
              googleStatusEl.textContent = saLaunchedText(Date.now());
            }
            applyLaunchedBadge("google", Date.now());
            rb.textContent = "Report addressed in Thunderbird\u2026";
            setTimeout(function () {
              rb.disabled = false;
              rb.textContent = "Report phishing to Google";
            }, 8000);
          });
        });
        reportPhishBtn = rb;
      }
    }
    // v1.0.70: the ACID-style sender-domain trace — lanes 2
    // and 3 beside the mail lane above. The RrSG's ACID tool
    // splits an abuse case three ways (mail host / website
    // host / registrar) because a fraud operation rents all
    // three separately; Michael's Nov 3 2026 hand-run on a
    // real case found two desks the mail trace never sees.
    // The lib traces the From domain lazily
    // (traceSenderDomain): A-record resolution (CNAMEs
    // followed) -> IP RDAP for the website host, and domain
    // RDAP for the registrar block. It runs HERE, after the
    // mail lanes have rendered, never inside investigate() —
    // the mail pipeline's network behavior is pinned, and
    // these lanes are garnish: any failure simply means the
    // sections below never appear. The sections are built
    // only when the trace lands, and only while this render
    // is still the current message (the PID lane's staleness
    // guard, same msgKey). They slot in directly above the
    // PID section — the fight order reads mail host, website
    // host, registrar, then the report lanes and PID below.
    // v1.0.71 fix (Michael's live test, Nov 4 2026): the new
    // sections DO get action-history lanes/badges now. He sent
    // the registrar complaint (July Name, hzxhqz.com) and the
    // panel showed no timestamp at all, while the Forward lane
    // right above it carried its \u2713 badge \u2014 so he could not
    // tell the lane had run. "website" and "registrar" joined
    // SA_LANES, their section toggles are registered in
    // badgeTargets below, wireCompose records the launch, and
    // the history preset at the end of this function badges a
    // returning panel (these sections render asynchronously,
    // after the main render's own preset callback has fired).
    function renderDomainTraceSections() {
      var w = a.websiteHost;
      var pidToggle = stack.querySelector("#sf-sec-pid-toggle");
      // v1.0.95: the spoofed-domain notice plan (lib
      // spoofNoticePlan) — computed once here, from the
      // analysis plus the sender site's published email
      // the lane gate's probe found. The suppression note
      // below points at the lane when it exists; the lane
      // itself renders at the end of this pass.
      var noticePlan = window.SpamAvenger.spoofNoticePlan
        ? window.SpamAvenger.spoofNoticePlan(a,
            a.laneGate ? a.laneGate.senderSiteEmail : null)
        : null;
      var notice = noticePlan
        ? window.SpamAvenger.buildSpoofNotice(a, noticePlan)
        : null;
      // v1.0.72: lane-gating outcomes that REPLACE a section
      // with one plain explanation line (runLaneGating ran
      // before this render and recorded them on the analysis):
      // the sender domain has no live website (Michael's exact
      // sentence — no button, no drafted complaint), or a
      // website exists but the company hosting it is hidden
      // behind a front-door proxy whose origin never leaked
      // (names nobody — the front-door company is never
      // mentioned to the user). The registrar section and the
      // report lanes are untouched by both.
      // Public 1.0.72 release (internal build .73): every
      // note that stands in for an absent lane OPENS with
      // the lane's name in bold (Michael's call, Nov 8
      // 2026) — an unlabeled explanation reads as a
      // NEIGHBORING lane's warning (his vitluma.fun catch:
      // the no-website note sat under the FTC row and read
      // as an FTC warning). The sentence itself is
      // unchanged; the label does the attributing. And the
      // note no longer renders in place at all: it is
      // COLLECTED into the Blocked lanes group at the
      // bottom of the stack (see addBlockedNote), where
      // the labels matter even more — notes from several
      // lanes sit side by side there, each naming its own.
      function placeGateNote(label, text) {
        var n = h("p", { "class": "sf-note" },
          h("b", null, label), " " + text);
        addBlockedNote(n);
        return n;
      }
      if (a.spoofDomainSuppressed) {
        // Public 1.0.72 release (internal build .73): the
        // From domain is spoofed (runLaneGating's composite
        // trigger) — BOTH domain lanes are suppressed and
        // this one note stands where they would have. It
        // supersedes the website-only gate notes below: it
        // explains both absences.
        placeGateNote("Website host and Registrar:",
          window.SpamAvenger.SPOOF_DOMAIN_EXPLANATION);
        if (notice) {
          placeGateNote("Notify the spoofed domain:",
            "The domain's owner is notified instead \u2014 " +
            "see the notice lane below.");
        }
        // The traced facts are still evidence: the website
        // rows join Show details in the same prefixed form
        // the no-contact branch below uses. (The Show
        // details gate holds the toggle until this render,
        // so the rows are present before it can first open.)
        if (w && w.ip) {
          details.appendChild(mkRow("Website domain",
            w.domain || "unknown"));
          details.appendChild(mkRow("Website IP", w.ip +
            (w.checkedDate ? " (checked " + w.checkedDate + ")" : ""),
            true));
          if (w.host && w.host !== "unknown") {
            details.appendChild(mkRow("Website host", w.host));
          }
          if (w.org) {
            details.appendChild(mkRow("Website owned by", w.org));
          }
          details.appendChild(mkRow("Website abuse contact",
            w.abuse || "not published"));
        }
      } else if (a.websiteSuppressed) {
        placeGateNote("Website host complaint:",
          window.SpamAvenger.NO_SITE_EXPLANATION);
      } else if (a.websiteHostHidden) {
        placeGateNote("Website host complaint:",
          window.SpamAvenger.HOST_HIDDEN_EXPLANATION);
      }
      function placeAbovePid(sec) {
        if (pidToggle) {
          stack.insertBefore(sec.toggle, pidToggle);
          stack.insertBefore(sec.panel, pidToggle);
        }
        regroupLanes();
      }
      // v1.0.98 (Michael's ruling, Dec 21 2026): a flat
      // lane section — plain heading, lane content on
      // the panel face, no accordion chrome and no
      // collapse (his Dec 12 rule: action buttons sit
      // on the face, never inside a fold). The heading
      // carries the launched badge the toggle used to.
      // Detail/explainer folds inside the lane stay
      // collapsed exactly as they are.
      // v1.0.98 heading purge (Michael's ruling, later
      // Dec 21 2026, walking Gmail RC09: "Pretty close
      // looks really good" — then the lines to delete):
      // a heading the button text already covers does
      // not render at all. heading === null builds the
      // section with NO heading line (the Link host
      // shapes: "I don't think that's doing the user
      // any good. I think the text on the button ...
      // covers it"); the launched badge rides the
      // button alone there.
      function flatLaneSection(id, heading) {
        var el = h("div", { "class": "sf-flat-section",
          "id": id });
        var head = null;
        if (heading) {
          head = h("p", { "class": "sf-flat-heading" },
            heading);
          el.appendChild(head);
        }
        stack.appendChild(el);
        if (pidToggle) stack.insertBefore(el, pidToggle);
        regroupLanes();
        return { el: el, heading: head };
      }
      // RC13: the flattened email lanes are action rows,
      // not sections — the row alone takes the place
      // above PID.
      function placeRowAbovePid(row) {
        if (pidToggle) {
          stack.insertBefore(row.toggle, pidToggle);
        }
        regroupLanes();
      }
      // Shared Open-in-Thunderbird wiring for the two new email
      // complaints: the mail lane's flow (fit, paste fallback
      // with the full text copied, label swap) against the
      // lane's own complaint via fitGivenComplaint.
      // Public 1.0.72 release (internal build .73): the
      // website and registrar buttons now carry the launched
      // badge beside a .sf-btn-label span, exactly like the
      // mail lane's — so the label swap rewrites the span
      // when the button has one (see the click handler).
      function wireCompose(btn, complaint, lane) {
        btn.addEventListener("click", function () {
          var plan = window.SpamAvenger.fitGivenComplaint(
            accountIndex(), complaint);
          if (!plan) return;
          // v1.0.71 fix: the compose opened \u2014 the lane was
          // launched, same wording as every other lane
          // ("Launched", never "Sent": the user reviews and
          // sends in the compose themselves).
          // Public 1.0.72 release (internal build .73): the
          // badge now lives on this button TOO (the stamp
          // parity fix — see the registry comment above), so
          // the paste label swap below rewrites the button's
          // .sf-btn-label span when it has one, never the
          // whole button: a textContent write would wipe the
          // badge span riding beside the label (the complaint
          // lane's test5 hazard). Every wired button carries
          // the span since the link host joined the stamp
          // system; a button without one keeps the
          // whole-button swap.
          if (lane) {
            recordLaunched(lane);
            applyLaunchedBadge(lane, Date.now());
          }
          if (plan.mode === "paste") {
            var swapEl = btn.querySelector(
              ".sf-btn-label, .sf-acc-label") || btn;
            saCopyLabel(swapEl, plan.complaint.body,
              "Copied! Paste into the email (Ctrl+V), then Send",
              "Copy failed \u2014 click again to re-copy, then paste (Ctrl+V)");
          }
          window.open(plan.url, "_blank", "noopener");
        });
      }
      // v1.0.97 (ported from the Gmail build's 1.0.90
      // RC04): the SENDING ACCOUNT'S PROVIDER lane. The
      // trace (lib traceSenderDomain) resolved the From
      // domain's mail provider and, when the From is a
      // genuine authenticated account there, built
      // a.accountComplaint: a complaint to the provider's
      // abuse desk aimed at the ACCOUNT. It renders FIRST
      // among the domain-trace lanes so it sits directly
      // beside the mail (IP) lane above it — the two
      // accuse different companies (the worked example:
      // Zenlayer rented the sending address, OPTAGE
      // holds the account). The mail lane carries the
      // lib's one-line role line saying what it accuses
      // (accountPairRoleLines), riding directly under
      // the mail lane's toggle; the account lane itself
      // renders bare (the Gmail build's RC08 ruling).
      // When the case fired but no desk could be
      // resolved, no button is offered — a Blocked lanes
      // note names the provider and the account instead.
      if (a.accountComplaint && !a.spoofDomainSuppressed) {
        var pairLines = window.SpamAvenger.accountPairRoleLines
          ? window.SpamAvenger.accountPairRoleLines(a) : null;
        if (pairLines && pairLines.ip) {
          var ipLaneToggle = stack.querySelector(
            "#sf-sec-complaint-toggle");
          if (ipLaneToggle && ipLaneToggle.parentNode) {
            ipLaneToggle.parentNode.insertBefore(
              h("p", { "class": "sf-role sf-status" },
                pairLines.ip),
              ipLaneToggle.nextSibling);
          }
        }
        var acctRow = acc.actionRow("sf-sec-account",
          "sf-btn-green",
          "Account complaint \u2014 open in Thunderbird, " +
          "just click Send",
          function () {}, null, "");
        badgeTargets.account = { el: acctRow.toggle };
        placeRowAbovePid(acctRow);
        wireCompose(acctRow.toggle, a.accountComplaint,
          "account");
      } else if (a.accountProviderCase && a.accountProvider &&
          !a.spoofDomainSuppressed) {
        var acctName = (window.SpamAvenger.senderEmail
          ? window.SpamAvenger.senderEmail(a.from)
          : "") || a.from || "The sender account";
        placeGateNote("Account complaint:",
          acctName + " is a real account at " +
          (a.accountProvider.name ||
            a.accountProvider.providerDomain ||
            "its mail provider") +
          " \u2014 the account itself is the offender \u2014 " +
          "but no published abuse address could be found " +
          "for the provider, so no complaint was prepared.");
      }
      if (w && w.ip && !a.websiteSuppressed && !a.websiteHostHidden &&
          !a.spoofDomainSuppressed) {
        var hint = w.formLane === "ovh" ? OVH_FORM_HINT
          : (w.formLane ? HYPER_FORM_HINTS[w.formLane] : null);
        // v1.0.99 respin: yield before claiming when
        // the link-host leg (already traced by now)
        // will render the same form for the same
        // domain, so the survivor carries the
        // hosted-page evidence; otherwise claim the
        // pair so a later payload leg stands down.
        var wFormDup = false;
        if (w.formLane && hint && a.linkHost &&
            !a.linkHostHidden &&
            String(a.linkHost.domain || "").toLowerCase() ===
              String(w.domain || "").toLowerCase() &&
            a.linkHost.formLane === w.formLane) {
          wFormDup = true;
        }
        if (w.formLane && hint && !wFormDup &&
            claimFormLane(w.formLane, w.domain)) {
          // Form-only website host: the mail lane's form-kit
          // presentation governs — evidence box + one button
          // that copies it and opens the host's own form. The
          // evidence block is the lib's website-truthful one
          // (buildHostingFormEvidence): the mail kit's slices
          // claim the message was SENT from the report IP,
          // which is false for a website address, so this lane
          // carries no per-field steps.
          var wFormSec = acc.section("sf-sec-website", "sf-btn-blue",
            "Website host \u2014 use their form");
          badgeTargets.website = { els: [wFormSec.toggle] };
          placeAbovePid(wFormSec);
          var wfw = h("div", { "class": "sf-complaint" });
          // 1.0.94 (RC14 port): the kit's material
          // collects into wKitNodes and lands in ONE
          // collapsed "Report details" disclosure ahead
          // of the button's actions row — the section's
          // face is its heading + the button. Content
          // byte-untouched.
          var wKitNodes = [];
          if (hint.fact) {
            wKitNodes.push(h("p", { "class": "sf-note" }, hint.fact));
          }
          wKitNodes.push(h("p", { "class": "sf-note" },
            "The website for " + w.domain + " \u2014 the domain " +
            "that sent this message \u2014 is hosted by " +
            hint.label + " at " + w.ip + ". Your report " +
            "details are in the box below. The button copies " +
            "them to your clipboard and opens the " +
            hint.label + " abuse form. " +
            (hint.pick ? hint.pick + " " : "") +
            "On the form, paste into the details field \u2014 " +
            "Ctrl+V, or right-click and choose Paste \u2014 " +
            "then submit the form."));
          wKitNodes.push(h("b", null,
            "Form evidence \u2014 paste into the " + hint.label +
            " abuse form"));
          var wEta = h("textarea", { id: "sf-website-evidence" });
          wEta.readOnly = true;
          wEta.value =
            window.SpamAvenger.buildHostingFormEvidence(a) || "";
          wKitNodes.push(wEta);
          if (hint.showLink) {
            wKitNodes.push(h("p", { "class": "sf-fine" },
              "Abuse form: ",
              h("a", { href: hint.url, target: "_blank",
                rel: "noopener" }, hint.linkText)));
          }
          var wFormBtnLabel = h("span", { "class": "sf-btn-label" },
            "Copy evidence & open the " + hint.label +
            " abuse form \u2014 " + (w.domain || ""));
          var wFormBtn = h("button", { id: "sf-open-website-form",
            "class": "sf-btn-blue", "type": "button" }, wFormBtnLabel);
          badgeTargets.website.els.push(wFormBtn);
          wFormBtn.addEventListener("click", function () {
            saCopyLabel(wFormBtnLabel, wEta.value,
              "Copied! The form is open \u2014 paste into its details field (Ctrl+V or right-click \u2192 Paste)",
              "The form is open \u2014 copy failed, click the button again");
            recordLaunched("website");
            applyLaunchedBadge("website", Date.now());
            // v1.0.96 (RC01): the AWS branch, same as the
            // mail kit's and the link-host kit's — this
            // door stashed only the generic fields, so an
            // AWS-hosted website left the form guide with
            // no case to load.
            // v1.0.98 guide-content audit (Dec 21
            // 2026): the stash centers the reported
            // website — its URL in the generic/AWS
            // fields, the website-truthful evidence as
            // Comments, no sender address standing in
            // for the site's.
            var wUrl = w.domain
              ? ["https://" + w.domain + "/"] : [];
            if (hint === HYPER_FORM_HINTS.aws) {
              stashThenOpen(hint.url, function () {}, null, {
                urls: wUrl,
                ip: "",
                server: "",
                aws: {
                  headerBody: window.SpamAvenger
                    .buildFormFieldEvidence(a, "headersBody") || "",
                  urls: wUrl,
                  comments: wEta.value || ""
                }
              })({});
            } else {
              stashThenOpen(hint.url, function () {}, null, {
                description: wEta.value || "",
                comments: wEta.value || "",
                evidence: wEta.value || "",
                urls: wUrl,
                ip: "",
                server: "",
                date: a.date || ""
              })({});
            }
          });
          var wActions = h("div", { "class": "sf-actions" },
            wFormBtn);
          wfw.appendChild(wActions);
          // v1.0.98 (Michael's ruling, Dec 21 2026): the
          // website kit's "Report details" fold is
          // DELETED with the payload Registrar/Host folds
          // — note, evidence box and form link only
          // recited what the guide/evidence holds. wEta
          // stays as the button's copy source.
          wFormSec.panel.appendChild(wfw);
        } else if (w.formLane && hint) {
          // Deduplicated/yielded: the same form for
          // this domain stands on the link-host leg.
          // No second button, no email fallback.
        } else if (a.websiteComplaint) {
          // RC13: FLAT — a one-click green row, not an
          // accordion. The fact rows, explainer note,
          // draft preview box, standing paste warning and
          // per-lane send-as copy are gone; the draft
          // opens in the compose through the same
          // wireCompose wiring the inner button used (it
          // owns the row's click — the actionRow fire slot
          // is a deliberate no-op). The badge rides the
          // row itself.
          var wRow = acc.actionRow("sf-sec-website",
            "sf-btn-green",
            "Website host complaint \u2014 open in Thunderbird, just click Send",
            function () {}, null, "");
          badgeTargets.website = { el: wRow.toggle };
          placeRowAbovePid(wRow);
          wireCompose(wRow.toggle, a.websiteComplaint,
            "website");
        } else {
          // Public 1.0.72 release (internal build .73),
          // Michael's call Nov 8 2026: NO blue info-only
          // section here. Blue means "needs a few steps from
          // you, and I'll guide you through them" — a host
          // with no published abuse contact has no steps and
          // nothing to click, so there is no button, no
          // toggle, and no badge target. The facts move into
          // Show details as prefixed rows instead (prefixed
          // because the details block already carries the
          // MAIL host's unprefixed Sending IP / Server /
          // Owned by / Abuse contact rows). The Show details
          // gate at the top of this render holds the toggle
          // until this trace settles, so these rows are
          // always present the first time the details open.
          details.appendChild(mkRow("Website domain",
            w.domain || "unknown"));
          details.appendChild(mkRow("Website IP", w.ip +
            (w.checkedDate ? " (checked " + w.checkedDate + ")" : ""),
            true));
          if (w.host && w.host !== "unknown") {
            details.appendChild(mkRow("Website host", w.host));
          }
          if (w.org) {
            details.appendChild(mkRow("Website owned by", w.org));
          }
          details.appendChild(mkRow("Website abuse contact",
            "not published"));
        }
      }
      // v1.0.72: the LINK host section — whoever hosts the
      // page the message's primary link leads to, traced by
      // runLaneGating (live check on the link's host, then the
      // same DNS + RDAP identity work as the website lane,
      // with front-door origin discovery behind it). Phish
      // payloads virtually never live on the From domain; they
      // live where the button points, and that host is the
      // killable asset. Rendered only when the link's page is
      // LIVE (a dead or parked link host gets no section — the
      // Safe Browsing gating in applyClassification covers the
      // consequence) and its desk isn't the mail lane's own
      // (runLaneGating suppresses that duplicate). The three
      // shapes mirror the website section's exactly.
      var lh = a.linkHost;
      // v1.0.99 respin (WhatsApp specimen): a primary
      // link on a dressing platform (wa.me click-to-
      // chat, a Facebook page) gets no link-host lane
      // either — the payload row's Blocked lanes note
      // is the whole story for that domain.
      if (lh && window.SpamAvenger &&
          window.SpamAvenger.dressingForUrls) {
        var lhUrls = lh.url ? [lh.url]
          : (a.urls || []).slice(0, 1);
        if (window.SpamAvenger.dressingForUrls(lhUrls) ||
            (lh.domain && window.SpamAvenger.dressingForUrls(
              ["https://" + lh.domain + "/"])) ||
            (window.SpamAvenger.isPopularHost &&
             (window.SpamAvenger.isPopularHost(
                window.SpamAvenger.hostOfUrl
                  ? window.SpamAvenger.hostOfUrl(lhUrls[0] || "")
                  : "") ||
              window.SpamAvenger.isPopularHost(lh.domain || "")))) {
          lh = null;
        }
      }
      if (lh && window.SpamAvenger && window.SpamAvenger.platformForHost) {
        var pLink = window.SpamAvenger.primaryLinkDomain ? window.SpamAvenger.primaryLinkDomain(a) : "";
        var uHost = (lh.url && window.SpamAvenger.hostOfUrl) ? window.SpamAvenger.hostOfUrl(lh.url) : "";
        if ((lh.domain && window.SpamAvenger.platformForHost(lh.domain)) ||
            (uHost && window.SpamAvenger.platformForHost(uHost)) ||
            (pLink && window.SpamAvenger.platformForHost(pLink))) {
          lh = null;
        }
      }
      if (lh && lh.formLane && a.hyperscaler && lh.formLane === a.hyperscaler) {
        lh = null;
      }
      // v1.0.99 panel-clarity-2 (Michael's httpbin test,
      // Dec 25 2026): the panel showed "Link site:
      // httpbin.org" twice with the identical Amazon AWS
      // form button under each. Determination from the
      // code: this link-host section and the payload
      // row's host leg are the SAME report — same domain,
      // same form, same evidence builder
      // (buildLinkFormEvidenceFor, hosted-page frame) —
      // not two desks. When the payload row for this
      // domain will render its host leg (form or email),
      // this section stands down; the row's leg is the
      // one button. The section survives only where the
      // row renders no host lane (bystander/furniture
      // rows, platform rows), so no report is lost.
      // NOTE (same-night respin): this check alone
      // never fired in real Thunderbird — the payload
      // trace lands AFTER this render, so
      // a.payloadDomains is empty here. It stays as a
      // belt for paths where rows already exist; the
      // claimFormLane registry is the guard that
      // actually dedupes across the async gap.
      if (lh && lh.ip && a.payloadDomains) {
        var lhDom = String(lh.domain || "").toLowerCase();
        var SAreg = window.SpamAvenger &&
          window.SpamAvenger.registrableDomain;
        if (SAreg) lhDom = SAreg(lhDom) || lhDom;
        var rowCovers = a.payloadDomains.some(function (pd) {
          if (!pd || pd.platform || pd.furnitureOnly ||
              pd.coveredBySender || pd.benign) return false;
          var pdDom = String(pd.domain || "").toLowerCase();
          if (SAreg) pdDom = SAreg(pdDom) || pdDom;
          if (!pdDom || pdDom !== lhDom) return false;
          if (pd.hostInfo && pd.hostInfo.ip &&
              pd.hostInfo.formLane && pd.hostFormEvidence) {
            return true;
          }
          return !!pd.hostComplaint;
        });
        if (rowCovers) lh = null;
      }
      // v1.0.98: no lh requirement here — on the hidden
      // path a.linkHost is never set (finishLink is not
      // called), so requiring it made this lane dead in
      // Thunderbird; the Gmail build's gate has no such
      // requirement. Found while flattening this lane
      // (Michael's Dec 21 2026 ruling) and pinning it
      // rendering on the face.
      var linkCfDressing = false;
      try {
        var SADc = window.SpamAvenger;
        linkCfDressing = !!(
          (SADc.isPopularHost && SADc.hostOfUrl &&
           SADc.primaryLink &&
           SADc.isPopularHost(
             SADc.hostOfUrl(SADc.primaryLink(a) || ""))) ||
          (SADc.dressingForUrls &&
          (SADc.dressingForUrls(
             [SADc.primaryLink ? SADc.primaryLink(a) || "" : ""]) ||
           (a.linkCloudflare &&
            SADc.dressingForUrls(
              ["https://" +
               (a.linkCloudflare.host ||
                a.linkCloudflare.domain || "") + "/"])))));
      } catch (e) {}
      var linkCfDomain = (a.linkHostHidden && a.linkCloudflare &&
          !linkCfDressing)
        ? claimCloudflareDomain(
            (a.linkCloudflare && a.linkCloudflare.domain) ||
            (a.linkCloudflare && a.linkCloudflare.host) || "")
        : null;
      if (a.linkHostHidden && a.linkCloudflare && linkCfDomain) {
        // v1.0.92: the link host hides behind Cloudflare
        // and its origin never leaked — but Cloudflare
        // itself is a door. Its abuse form forwards the
        // report to the hosting provider and the site
        // operator and gives the host the real server
        // address; on a confirmed phishing page it can
        // also put a warning page in front of it. The
        // lane mirrors the other form lanes: one blue
        // button that copies the evidence, stashes
        // the case and opens the form, and reportfill's
        // guide pane on abuse.cloudflare.com fills the
        // form's evidence boxes (never the reporter's
        // details, never the notification choices, never
        // submit).
        // v1.0.98: flat, like the payload section —
        // Michael: "make that go flat as well" (Dec 21
        // 2026). No accordion bar; the lane and its
        // button stand on the face.
        var cfSec = flatLaneSection("sf-sec-linkhost",
          null);
        badgeTargets.linkhost = { els: [] };
        var cfw = h("div", { "class": "sf-complaint" });
        // v1.0.98: the two explainer boxes that stood
        // here (Cloudflare hides the real host / the
        // contact-details choice) are DELETED, not
        // folded — Michael, Dec 21 2026, on the Gmail
        // RC05 screenshot: "that tweak added a whole
        // page of a blue box that just has to totally
        // go away." Flattening the accordion exposed
        // them on the face; heading and button are the
        // whole lane now. The form guide on the
        // Cloudflare form itself flags the
        // contact-details choice.
        // v1.0.98 guide-content audit (Dec 21 2026):
        // the evidence is the link-host frame — the
        // page behind Cloudflare and the forwarding
        // ask — not the sender-frame "description"
        // slice, which told Cloudflare the message
        // originated from its network and was sent
        // from the sender's IP on another provider
        // (the wrong-centering class Michael caught
        // on the Gmail build's OVHcloud guide). The
        // payload rows' Cloudflare door already
        // carried its scoped sibling.
        var cfEvidence = window.SpamAvenger
          .buildLinkCloudflareEvidence
          ? (window.SpamAvenger
              .buildLinkCloudflareEvidence(a) || "")
          : "";
        var cfUrls = (a.urls || []).slice(0, 10)
          .map(function (u) { return String(u); });
        // RC15: no evidence textarea — the button copies
        // and stashes the built evidence string, and the
        // guide on the form carries the full text.
        var cfEta = { value: cfEvidence };
        var cfBtnLabel = h("span", { "class": "sf-btn-label" },
          cloudflareBtnLabel(linkCfDomain));
        var cfBtn = h("button", { id: "sf-open-cf-form",
          "class": "sf-btn-blue", "type": "button" }, cfBtnLabel);
        badgeTargets.linkhost.els.push(cfBtn);
        cfBtn.addEventListener("click", function () {
          saCopyLabel(cfBtnLabel, cfEta.value,
            "Copied! The form is open \u2014 the guide there " +
              "fills its evidence boxes",
            "The form is open \u2014 the guide there " +
              "fills its evidence boxes");
          // The category is read at click time, when the
          // classification has settled: a fraud-bucket
          // message (credential phish, brand impersonation)
          // opens Cloudflare's phishing form; anything
          // else opens the form's front door and the
          // guide names the closest category there.
          var cfPhish = a.bucket === "fraud";
          var cfFormUrl = cfPhish
            ? "https://abuse.cloudflare.com/phishing"
            : "https://abuse.cloudflare.com/";
          stashThenOpen(cfFormUrl, function () {}, null, {
            description: cfEvidence,
            comments: cfEvidence,
            evidence: cfEvidence,
            // Guide-content audit centering: the
            // fronted link is the reported thing; the
            // sender's address stays out of the
            // generic fields (it rides labeled inside
            // the evidence text).
            urls: cfUrls,
            ip: "",
            server: "",
            cloudflare: {
              urls: cfUrls,
              comments: "",
              evidence: cfEvidence,
              category: cfPhish ? "phishing" : "general",
              domain: a.linkCloudflare.host || ""
            }
          })({});
          recordLaunched("linkhost");
          applyLaunchedBadge("linkhost", Date.now());
        });
        cfw.appendChild(
          h("div", { "class": "sf-actions" }, cfBtn));
        cfSec.el.appendChild(cfw);
      } else if (a.linkHostHidden && !a.linkCloudflare &&
          !linkCfDressing) {
        placeGateNote("Link host complaint:",
          window.SpamAvenger.HOST_HIDDEN_EXPLANATION);
      } else if (lh && lh.ip) {
        var lHint = lh.formLane === "ovh" ? OVH_FORM_HINT
          : (lh.formLane ? HYPER_FORM_HINTS[lh.formLane] : null);
        // Claim the (form + domain) pair: the payload
        // row for this site renders later (its trace
        // rides behind this render) and must not put
        // up the identical button a second time.
        if (lh.formLane && lHint &&
            claimFormLane(lh.formLane, lh.domain)) {
          var lFormSec = flatLaneSection("sf-sec-linkhost",
            null);
          // Public 1.0.72 release (internal build .73): the
          // link host joins the launched-stamp system
          // (Michael's field catch, Nov 8 2026 — its toggle
          // and button never stamped while the registrar
          // lane beside it stamped both). Two-target shape
          // like website/registrar: the heading first
          // (v1.0.98 flat section; the toggle before it),
          // the inner button pushed in below.
          badgeTargets.linkhost = { els: [] };
          var lfw = h("div", { "class": "sf-complaint" });
          // 1.0.94 (RC14 port): the kit's material
          // collects into lKitNodes — fact, note,
          // evidence heading + box, form link, and the
          // per-field steps below — and lands in ONE
          // collapsed "Report details" disclosure ahead
          // of the button's actions row. The disclosure
          // is built after the steps join the array.
          // Content byte-untouched.
          var lKitNodes = [];
          if (lHint.fact) {
            lKitNodes.push(h("p", { "class": "sf-note" }, lHint.fact));
          }
          lKitNodes.push(h("p", { "class": "sf-note" },
            "The page this message's link leads to — " +
            (lh.url || lh.domain) + " — is hosted by " +
            lHint.label + " at " + lh.ip + ". Your report " +
            "details are in the box below. The button copies " +
            "them to your clipboard and opens the " +
            lHint.label + " abuse form. " +
            ((lHint.linkPick || lHint.pick)
              ? (lHint.linkPick || lHint.pick) + " " : "") +
            "On the form, paste into the details field — " +
            "Ctrl+V, or right-click and choose Paste — " +
            "then submit the form."));
          lKitNodes.push(h("b", null,
            "Form evidence — paste into the " + lHint.label +
            " abuse form"));
          var lEta = h("textarea", { id: "sf-link-evidence" });
          lEta.readOnly = true;
          lEta.value =
            window.SpamAvenger.buildLinkFormEvidence(a) || "";
          lKitNodes.push(lEta);
          if (lHint.showLink) {
            lKitNodes.push(h("p", { "class": "sf-fine" },
              "Abuse form: ",
              h("a", { href: lHint.url, target: "_blank",
                rel: "noopener" }, lHint.linkText)));
          }
          var lFormBtnLabel = h("span", { "class": "sf-btn-label" },
            "Copy evidence & open the " + lHint.label +
            " abuse form \u2014 " + (lh.domain || ""));
          var lFormBtn = h("button", { id: "sf-open-link-form",
            "class": "sf-btn-blue", "type": "button" }, lFormBtnLabel);
          badgeTargets.linkhost.els.push(lFormBtn);
          lFormBtn.addEventListener("click", function () {
            // The label lives in its own span (the website
            // form button's arrangement): the swap rewrites
            // the span, never the whole button, so the
            // launched badge riding beside it survives.
            saCopyLabel(lFormBtnLabel, lEta.value,
              "Copied! The form is open \u2014 paste into its details field (Ctrl+V or right-click \u2192 Paste)",
              "The form is open \u2014 copy failed, click the button again");
            // recordLaunched also records the sighting
            // (saDeskFor has the linkhost case) — the launch
            // this button always made, now timestamped like
            // every other lane's.
            recordLaunched("linkhost");
            applyLaunchedBadge("linkhost", Date.now());
            // v1.0.96 (RC01): the AWS branch the sender-IP
            // kit has carried since v1.0.88 — this kit
            // stashed only the generic fields, so the AWS
            // guide on the form found no case and stood
            // down (reportfill's guideAws names this kit
            // in its stand-down comment; the owner's
            // 1.0.95 live test hit it). The payload is the
            // mail kit's, slice for slice.
            if (lHint === HYPER_FORM_HINTS.aws) {
              // v1.0.98 guide-content audit (Dec 21
              // 2026): the guide's URL box takes the
              // hosted page and its Comments the
              // link-frame slice — the message's link
              // list and the sender-frame narrative
              // centered the redirector/sender on a
              // hosted-page report (the kit's own
              // per-field steps already used
              // linkComment; the stash did not).
              stashThenOpen(lHint.url, function () {}, null, {
                urls: lh.url ? [lh.url]
                  : (a.urls || []).slice(0, 10)
                      .map(function (u) { return String(u); }),
                ip: "",
                server: "",
                aws: {
                  headerBody: window.SpamAvenger
                    .buildFormFieldEvidence(a, "headersBody") || "",
                  urls: lh.url ? [lh.url]
                    : (a.urls || []).slice(0, 10)
                        .map(function (u) { return String(u); }),
                  comments: window.SpamAvenger
                    .buildFormFieldEvidence(a, "linkComment") ||
                    window.SpamAvenger
                      .buildFormFieldEvidence(a, "description") || ""
                }
              })({});
            } else {
              stashThenOpen(lHint.url, function () {}, null, {
                description: lEta.value || "",
                comments: lEta.value || "",
                evidence: lEta.value || "",
                // Guide-content audit centering: the
                // hosted page, no sender address.
                urls: lh.url ? [lh.url]
                  : (a.urls || []).slice(0, 10)
                      .map(function (u) { return String(u); }),
                ip: "",
                server: "",
                date: a.date || ""
              })({});
            }
          });
          var lActions = h("div", { "class": "sf-actions" },
            lFormBtn);
          // Public 1.0.73 release (queued-guided-form-
          // fields.md): per-field steps for the link-host
          // kit. The sender-IP kit has carried them since
          // 1.0.69; this kit pointed at the same form with
          // one evidence block and no per-box guidance, and
          // its facts differ (a hosted site, not a sender).
          // Same shape as the mail kit's steps: each names
          // the form's box, carries that box's slice with
          // its own copy button, and is skipped when its
          // slice can't be built. Copy-only buttons — the
          // launch stays the kit button above.
          if (lHint.linkFields && lHint.linkFields.length) {
            var lfWrap = h("div", { "class": "sf-form-fields" });
            lfWrap.appendChild(h("b", null,
              "Filling in the " + lHint.label +
              " form, field by field"));
            if (lHint.linkFieldsIntro) {
              lfWrap.appendChild(h("p", { "class": "sf-note" },
                lHint.linkFieldsIntro));
            }
            lHint.linkFields.forEach(function (fld) {
              var lfTxt = fld.copy
                ? window.SpamAvenger.buildFormFieldEvidence(a, fld.copy)
                : null;
              if (fld.copy && !lfTxt) return; // no slice, no step
              var lfBlock = h("div", { "class": "sf-form-field" });
              lfBlock.appendChild(h("b", null,
                "For the form\u2019s \u201C" + fld.box +
                "\u201D field"));
              if (fld.help) {
                lfBlock.appendChild(h("p", { "class": "sf-fine" },
                  fld.help));
              }
              if (fld.copy) {
                var lfTa = h("textarea", {});
                lfTa.readOnly = true;
                lfTa.value = lfTxt;
                lfBlock.appendChild(lfTa);
                var lfBtn = h("button", { "class": "sf-btn-blue",
                  "type": "button" },
                  "Copy for the " + fld.box + " field");
                lfBtn.addEventListener("click", function () {
                  saCopyLabel(lfBtn, lfTa.value,
                    "Copied! Paste it into the form\u2019s " +
                      fld.box + " field (Ctrl+V or right-click " +
                      "\u2192 Paste)",
                    "Copy failed \u2014 select the box above and copy it (Ctrl+C)");
                });
                lfBlock.appendChild(lfBtn);
              }
              lfWrap.appendChild(lfBlock);
            });
            lKitNodes.push(lfWrap);
          }
          lfw.appendChild(lActions);
          // v1.0.99 panel-clarity: no "Report details"
          // accordion on the main panel (Michael's
          // Dec 25 2026 ruling) — this was the fold
          // sitting under "Report to FTC" in his
          // screenshot, belonging to the AWS form below
          // it. The guide pane on the form carries the
          // field details; lEta stays the copy source.
          lFormSec.el.appendChild(lfw);
        } else if (lh.formLane && lHint) {
          // Deduplicated: this form for this domain
          // already stands on the website leg. No
          // second button, no email fallback to the
          // same desk.
        } else if (a.linkComplaint) {
          var lSec = flatLaneSection("sf-sec-linkhost",
            null);
          badgeTargets.linkhost = { els: [] };
          var lw = h("div", { "class": "sf-complaint" });
          // v1.0.95 (Gmail interface port, §19): the email
          // door wears the form lane's face. The paste
          // prediction runs FIRST (the element is never
          // rendered — it only answers "will this paste?")
          // and picks the button's label, so the label
          // tells the truth: in paste mode it names the
          // three keystrokes. The explainer, the six fact
          // rows and the draft move into ONE collapsed
          // "Details — click for details" disclosure in
          // their old order; the face keeps ONE
          // instruction line in paste mode and the
          // button (the heading line itself was deleted
          // in the Dec 21 2026 heading purge). (The Gmail build shipped this shape in
          // its RC19; the copy here is Thunderbird's own —
          // its compose flow is Thunderbird's, not "Open
          // in Gmail.")
          var lPaste = pasteWarnEl(a.linkComplaint);
          var lDetNodes = [];
          lDetNodes.push(h("p", { "class": "sf-note" },
            "Separate from the mail host above and from the " +
            "sender's own website: this is who hosts the PAGE " +
            "this message's link leads to — the page its " +
            "readers are sent to."));
          lDetNodes.push(mkRow("Page", lh.url || "unknown"));
          lDetNodes.push(mkRow("Domain", lh.domain || "unknown"));
          lDetNodes.push(mkRow("Website IP", lh.ip +
            (lh.checkedDate ? " (checked " + lh.checkedDate + ")" : ""),
            true));
          if (lh.host && lh.host !== "unknown") {
            lDetNodes.push(mkRow("Host", lh.host));
          }
          if (lh.org) lDetNodes.push(mkRow("Owned by", lh.org));
          lDetNodes.push(mkRow("Abuse contact", a.linkComplaint.to));
          var lTa = h("textarea", { id: "sf-link-text" });
          lTa.readOnly = true;
          lTa.value = "To: " + a.linkComplaint.to +
            "\nSubject: " + a.linkComplaint.subject +
            "\n\n" + a.linkComplaint.body;
          lDetNodes.push(lTa);
          var lBtn = h("button", { id: "sf-link-compose",
            "class": "sf-btn-green" },
            h("span", { "class": "sf-btn-label" },
              "Email " + (lh.org || "the link host") +
              " — open in Thunderbird, " + (lPaste
                ? "Ctrl+A, Ctrl+V, Send"
                : "just click Send")));
          badgeTargets.linkhost.els.push(lBtn);
          // The lane name rides wireCompose now (it used to
          // be null, with a bare sighting recorded by a
          // second listener): wireCompose records the launch
          // AND the sighting through recordLaunched, and
          // badges this button; the toggle mirrors it.
          wireCompose(lBtn, a.linkComplaint, "linkhost");
          if (lPaste) {
            lw.appendChild(h("p", { "class": "sf-note" },
              "In the draft that opens: Ctrl+A, Ctrl+V, " +
              "then Send."));
          }
          lw.appendChild(h("div", { "class": "sf-actions" }, lBtn));
          // v1.0.98 (Michael's ruling, Dec 21 2026): the
          // link-host email lane's "Details — click for
          // details" fold is DELETED with the payload
          // Registrar/Host folds — fact rows and a draft
          // preview the compose itself shows.
          lSec.el.appendChild(lw);
        } else {
          // Public 1.0.72 release (internal build .73): the
          // link host takes the same ruling as the website
          // host above — no blue info-only section, no
          // button, no toggle, no badge target. Its facts
          // move into Show details as prefixed rows, present
          // before the details can first open (the trace
          // gate at the top of this render sees to that).
          details.appendChild(mkRow("Link page",
            lh.url || "unknown"));
          details.appendChild(mkRow("Link domain",
            lh.domain || "unknown"));
          details.appendChild(mkRow("Link IP", lh.ip +
            (lh.checkedDate ? " (checked " + lh.checkedDate + ")" : ""),
            true));
          if (lh.host && lh.host !== "unknown") {
            details.appendChild(mkRow("Link host", lh.host));
          }
          if (lh.org) {
            details.appendChild(mkRow("Link owned by", lh.org));
          }
          details.appendChild(mkRow("Link abuse contact",
            "not published"));
        }
      }
      // v1.0.83: the registrar form kits' ONE box — a bold
      // heading and the numbered steps the USER takes, per
      // kit. The BrandFocus steps are Michael's approved
      // copy of Nov 24 2026, verbatim.
      // v1.0.84: the two nameabuse kits' steps grow by
      // the three steps Michael's completed BrandFocus
      // filing walked the same day (ZYABUSE-
      // 202611250910-3887): the Measures checkboxes on
      // the details step, the emailed 6-digit code on
      // the complainant step — real on zy after all; it
      // lives at step 3, behind "Send Verification
      // Code", and the code email is entirely in
      // Chinese — and the six declaration boxes on the
      // review step. Wanshang carries the same three
      // (its code step is walked fact since Nov 21
      // 2026, complaint WSABUSE-202611212348-8027, and
      // the platform's step structure is now confirmed
      // on zy too). July Name's steps are its
      // own walk (Nov 8 2026, case JY202611090000004):
      // Personal, its own emailed code, the report-type
      // boxes, the required legal-website field, the
      // required screenshot. GoDaddy's are its walked
      // autofill shape (Nov 23 2026). Newfold, eNom and
      // Alibaba were never walked end-to-end, so their
      // steps carry only what their desks' own replies
      // proved, plus the provisional line.
      function regActionsBox(kit, lane) {
        var head = "Use their form \u2014 this registrar " +
          "takes no reports by email.";
        var steps;
        if (kit === "brandfocus") {
          steps = [
            "1. Click the button below. It copies your " +
              "report and opens the form.",
            "2. Spam Avenger picks the category and " +
              "fills in the report details for you.",
            "3. For Measures Already Taken, check only " +
              "what\u2019s true \u2014 if you haven\u2019t " +
              "done any of them, check \u201CNo measures " +
              "have been taken.\u201D",
            "4. The complainant step asks for your own " +
              "details. Fill those in, click Send " +
              "Verification Code, and type in the " +
              "6-digit code it emails you. The email is " +
              "in Chinese; the code is the number in " +
              "it, and a translate tool can read the " +
              "rest. It\u2019s valid for 5 minutes.",
            "5. The last step asks you to read and " +
              "check six declaration boxes \u2014 those " +
              "are yours \u2014 then click Submit.",
            "6. Save the complaint number it gives you."
          ];
        } else if (kit === "wanshang") {
          steps = [
            "1. Click the button below. It copies your " +
              "report and opens the form.",
            "2. Spam Avenger picks the category and " +
              "fills in the report details for you.",
            "3. For Measures Already Taken, check only " +
              "what\u2019s true \u2014 if you haven\u2019t " +
              "done any of them, check \u201CNo measures " +
              "have been taken.\u201D",
            "4. The complainant step asks for your own " +
              "details. Fill those in, click Send " +
              "Verification Code, and type in the " +
              "6-digit code it emails you. The email is " +
              "in Chinese; the code is the number in " +
              "it, and a translate tool can read the " +
              "rest. It\u2019s valid for 5 minutes.",
            "5. The last step asks you to read and " +
              "check six declaration boxes \u2014 those " +
              "are yours \u2014 then click Submit.",
            "6. Save the complaint number it gives " +
              "you \u2014 it starts with WSABUSE-."
          ];
        } else if (kit === "julyname") {
          steps = [
            "1. Click the button below. It copies your " +
              "report and opens the form.",
            "2. If the form opens in Chinese, translate " +
              "it: use your browser\u2019s translate " +
              "button, at the right end of the address bar.",
            "3. Where the form asks who you are, choose " +
              "Personal. Enter an email address you can " +
              "read, click \u201CSend code\u201D, and type " +
              "in the 6-digit code it emails you.",
            "4. For the report type, check the first " +
              "box \u2014 fraud / phishing email. If the " +
              "spam links to a fake store, check the " +
              "second box (fraudulent phishing / " +
              "counterfeit websites) too.",
            "5. Paste the copied report into the " +
              "description field \u2014 it is built to fit " +
              "the form\u2019s 1,000-character cap. In " +
              "the \u201Clegal website\u201D field, put " +
              "the real website of the brand the spam is " +
              "impersonating (like www.brand.com) \u2014 " +
              "the form will not submit without it.",
            "6. Attach a screenshot that clearly shows " +
              "the reported domain and the date and " +
              "time \u2014 the form requires one. The easy " +
              "source: open the message\u2019s three-dot " +
              "menu in Thunderbird, choose \u201CShow " +
              "original\u201D, and screenshot the summary " +
              "table at the top.",
            "7. Submit, and save the report number it " +
              "gives you \u2014 it starts with JY."
          ];
        } else if (kit === "godaddy") {
          steps = [
            "1. Click the button below. It opens the " +
              "phishing report form.",
            "2. Spam Avenger fills in the boxes it " +
              "can. The guide pane on the form page says " +
              "what it filled and what it left, and why.",
            "3. Review the filled form. If a box sits " +
              "empty, its text is in the steps under " +
              "the button here.",
            "4. Submit the form yourself \u2014 nothing " +
              "is ever sent for you."
          ];
        } else if (kit === "alibaba") {
          head = "Use their form \u2014 this registrar\u2019s " +
            "email desk answers, but it directs reports " +
            "to its own form.";
          steps = [
            "1. Click the button below. It copies your " +
              "report and opens the Alibaba Cloud " +
              "Reporting Center.",
            "2. Choose \u201CIllegal Information " +
              "Reporting\u201D \u2014 that is the path for " +
              "spam and fraud. (\u201CInfringement " +
              "Reporting\u201D is for intellectual-" +
              "property claims only.)",
            "3. Paste the copied report into the " +
              "description field, and when it asks for " +
              "proof, upload the full original message " +
              "as a plain text (.txt) file, headers " +
              "included.",
            "4. Review and submit. The email complaint " +
              "stays below, if you\u2019d rather send it " +
              "that way."
          ];
        } else if (kit === "porkbun") {
          // 1.0.94: the Porkbun kit's steps (ported
          // from the original extension). Step 4 differs from
          // the original text by design: there it still
          // says the guide can't attach files, which
          // its own guide has contradicted since the
          // evidence attach landed — the port does not
          // repeat a claim its guide contradicts.
          steps = [
            "1. Click the button below. It copies your " +
              "report and opens the phishing form on " +
              "Porkbun\u2019s reporting portal.",
            "2. Spam Avenger\u2019s guide on the form " +
              "page fills in the boxes it can \u2014 " +
              "the link, the description, the brand, " +
              "the headers and the body \u2014 and walks " +
              "the one section at a time flow with " +
              "you, clicking Continue as each section " +
              "is ready. Your email address comes " +
              "first \u2014 that one is yours to fill in; " +
              "the guide never fills it in.",
            "3. Check the date box: the form fills " +
              "it in for you with today\u2019s date " +
              "\u2014 if the message reached you on an " +
              "earlier day, change it to that day.",
            "4. The form will not submit without " +
              "evidence attached: the guide on the " +
              "form attaches the full original message " +
              "as a plain text (.txt) file for you " +
              "\u2014 check it shows attached before " +
              "you submit. If it doesn\u2019t, the " +
              "last field step below walks the " +
              "by-hand way.",
            "5. Submit, and save the report ID it " +
              "shows you \u2014 with your email address " +
              "it is how you check the report\u2019s " +
              "status on the same portal."
          ];
        } else if (kit === "newfold") {
          steps = [
            "1. Click the button below. It copies your " +
              "report and opens the form.",
            "2. Paste the copied report into the field " +
              "that asks what happened \u2014 the text is " +
              "the report itself.",
            "3. Fill in your own details where the form " +
              "asks, review, and submit.",
            "4. This guide is provisional \u2014 this " +
              "form hasn\u2019t been walked end-to-end " +
              "yet. If a field doesn\u2019t match these " +
              "steps, trust the form in front of you."
          ];
        } else if (kit === "enom") {
          steps = [
            "1. Click the button below. It copies your " +
              "report and opens the form.",
            "2. Fill out every required field \u2014 " +
              "that is their rule. Paste the copied " +
              "report into the field that asks for " +
              "detail; it carries the sender, the links " +
              "and the headers.",
            "3. Review and submit \u2014 their Compliance " +
              "team picks reports up from the form, not " +
              "from email.",
            "4. This guide is provisional \u2014 this " +
              "form hasn\u2019t been walked end-to-end " +
              "yet. If a field doesn\u2019t match these " +
              "steps, trust the form in front of you."
          ];
        } else {
          steps = [
            "1. Click the button below. It copies your " +
              "report and opens the " + lane.label +
              " abuse form.",
            "2. Paste the copied report into the field " +
              "that asks what happened.",
            "3. Fill in your own details where the form " +
              "asks, review, and submit."
          ];
        }
        var box = h("p", { "class": "sf-note" },
          h("b", null, head));
        steps.forEach(function (ln) {
          box.appendChild(h("br"));
          box.appendChild(document.createTextNode(ln));
        });
        return box;
      }
      var ri = a.registrarInfo;
      // v1.0.73 (queued-registrar-no-contact.md): a registrar
      // record with NO registrar name and NO abuse contact —
      // Registro.br's .br shape: the registry registers
      // direct and its RDAP names no abuse desk anywhere —
      // leaves the section below nothing it can offer: no
      // form lane, no built complaint (it needs the abuse
      // address), not even the fallback note (which needs it
      // too). The section rendered anyway and dead-ended on
      // two fact rows (Michael's field find, Nov 21 2026).
      // Per his Nov 8 2026 ruling for the website/link lanes,
      // a dead-end section must not render: its facts move
      // to Show details as rows instead, in this same trace
      // pass, before the details can first open.
      var regFormLanePeek = (!a.spoofDomainSuppressed && ri &&
        window.SpamAvenger.registrarFormLane)
        ? window.SpamAvenger.registrarFormLane(a) : null;
      var regNoContact = !a.spoofDomainSuppressed && !!ri &&
        !ri.registrar && !ri.registrarAbuse && !regFormLanePeek;
      if (regNoContact) {
        if (ri.registered) {
          details.appendChild(mkRow("Domain registered",
            String(ri.registered).slice(0, 10)));
        }
        if (ri.registrant) {
          var ncRegParts = [ri.registrant.name,
            ri.registrant.org, ri.registrant.email]
            .filter(function (x) { return !!x; });
          if (ncRegParts.length) {
            details.appendChild(mkRow("Domain registrant",
              ncRegParts.join(", ")));
          }
        }
      }
      if (!regNoContact && !a.spoofDomainSuppressed && ri && (ri.registrar ||
                 ri.registered || ri.registrarAbuse ||
                 ri.registrant)) {
        // Public 1.0.72 release (internal build .73): July
        // Name Limited takes abuse reports only through its
        // own form (lib registrarFormLane) — for that
        // registrar alone, this section renders as the form
        // kit instead of the email lane.
        var regFormLane = window.SpamAvenger.registrarFormLane
          ? window.SpamAvenger.registrarFormLane(a) : null;
        // RC13: with no form lane this registrar builds NO
        // section — its email door renders as a flat row
        // below, and the fact rows that used to head the
        // section go with it (rw stays detached, a scratch
        // div nothing renders). The section survives only
        // for a form lane, whose kit needs the panel.
        // The fact rows ride inside the kit's Report
        // details fold, never on the face (Michael's
        // ruling, Dec 21 2026: host/registrar fact rows
        // are "shit that nobody gives a shit about" on
        // the panel face; they live in the evidence and
        // the fold).
        var regFlat = !regFormLane;
        var rSec = null;
        if (regFormLane) {
          rSec = acc.section("sf-sec-registrar", "sf-btn-blue",
            "Registrar report \u2014 use their form");
          badgeTargets.registrar = { els: [rSec.toggle] };
          placeAbovePid(rSec);
        }
        var rw = h("div", { "class": "sf-complaint" });
        var regFactNodes = [];
        if (ri.registrar) {
          regFactNodes.push(mkRow("Registrar", ri.registrar));
        }
        if (ri.registered) {
          regFactNodes.push(mkRow("Registered",
            String(ri.registered).slice(0, 10)));
        }
        if (ri.freshness && ri.freshness.fresh) {
          var phrase = ri.freshness.daysBefore === 0
            ? "the same day this email arrived"
            : (ri.freshness.daysBefore === 1
              ? "1 day before this email arrived"
              : ri.freshness.daysBefore +
                " days before this email arrived");
          rw.appendChild(h("p", { "class": "sf-warn" },
            "\u26A0 Registered " + phrase + " \u2014 a classic " +
            "fresh-domain fraud tell. Legitimate businesses " +
            "rarely start sending mail the week they register."));
        }
        if (ri.registrant) {
          var regParts = [ri.registrant.name, ri.registrant.org,
            ri.registrant.email].filter(function (x) { return !!x; });
          if (regParts.length) {
            regFactNodes.push(mkRow("Registrant",
              regParts.join(", ")));
          }
        }
        if (regFormLane) {
          // The registrar form kit, same shape as a deflector
          // host's: the evidence box plus one button that
          // copies it and opens the registrar's own form. No
          // email complaint, no Open in Thunderbird, no
          // copy-the-address button in this section — the
          // email desk is retired; the fact rows ride in
          // the kit's Report details fold.
          // (v1.0.80 exception: a lane carrying emailStays —
          // Alibaba Cloud — keeps its email complaint below
          // the kit; see the regEmailStays render after this
          // block.) The
          // form open is the lane's launched action, badged
          // like every form kit. v1.0.73: TWO kits share this
          // render — July Name's (the original) and Wanshang
          // Technology's (queued-wanshang-form-only-
          // registrar.md) — branched on the lane's `kit`: the
          // note, the field guide, the evidence heading and
          // the button label are each kit's own; the box, the
          // link line and the button machinery are shared.
          // v1.0.74: FOUR more kits join — Newfold,
          // BrandFocus, eNom and GoDaddy (their queued files,
          // Nov 23 2026) — on the generic branch below: one
          // shared note and heading/button built from the
          // lane's own label, with each kit's own short
          // PROVISIONAL field guide (none of the four forms
          // has been walked end-to-end yet).
          // v1.0.77: GoDaddy leaves the generic branch —
          // Michael walked its form live (Nov 23 2026) and
          // the v1.0.74 lane landed him on a category page
          // with no fields on it. Its kit now links straight
          // to the phishing report (the lane's URL, in lib),
          // carries a WALKED guide of its own below, and —
          // like the hyperscaler kits — renders the lane's
          // per-field steps under its button. The other
          // three stay provisional.
          // v1.0.81: BrandFocus leaves the generic branch
          // the same way — its own note and a WALKED guide
          // below (its platform is the outsourced service
          // the Wanshang walk covered). Newfold and eNom
          // stay provisional; Alibaba (v1.0.80) keeps its
          // own note over a provisional guide.
          var regKit = regFormLane.kit || "julyname";
          // v1.0.83: ONE actions-only box per kit. Until
          // now each kit carried TWO blue boxes — an intro
          // note and a "Walking their form" guide — and
          // even cut down they were mostly background:
          // dead-mailbox stories, platform kinship, scope
          // warnings, framing advice, and field limits on
          // boxes the add-on fills itself. Michael's call
          // (Nov 24 2026): "they don't care about the
          // background shit, they just need to know what
          // they have to do." So the note and the guide
          // merge into a single box of numbered steps —
          // only what the USER does. Framing lives in the
          // evidence text the kit copies; caps the kit
          // builds against are the kit's problem, not the
          // user's reading. Each kit's steps are drawn
          // ONLY from that kit's own walked facts — never
          // borrowed from a sibling lane's walk (the
          // BrandFocus 6-digit-code correction: that step
          // is Wanshang's walked fact, and it appears in
          // Wanshang's steps and nowhere else).
          // 1.0.94 (RC14 port): the kit's material —
          // the merged actions box, the evidence
          // heading + box, the form link, and the
          // per-field steps — collects into rKitNodes
          // and lands in ONE collapsed "Report details"
          // disclosure ahead of the button's actions
          // row, below. The registrar fact rows
          // (Registrar / Registered / Registrant) join
          // the fold (Michael's Dec 21 2026 ruling — no
          // fact rows on the face); the freshness
          // warning above stays on the face, and the
          // GoDaddy stash-status line stays under its
          // button.
          var rKitNodes = regFactNodes.slice();
          var regKitDisclosure = null;
          rKitNodes.push(regActionsBox(regKit, regFormLane));
          rKitNodes.push(h("b", null,
            regKit === "wanshang"
              ? "Form evidence \u2014 paste into the Wanshang " +
                "abuse form"
              : regKit === "julyname"
              ? "Form evidence \u2014 paste into the July Name " +
                "abuse form"
              : "Form evidence \u2014 paste into the " +
                regFormLane.label + " abuse form"));
          var rEta = h("textarea",
            { id: "sf-registrar-evidence" });
          rEta.readOnly = true;
          // The July Name kit shows and copies the SHORT
          // evidence (lib buildRegistrarShortEvidence):
          // the registrar's description field caps at the
          // lane's descriptionCap, which the full evidence
          // can never fit. What the user sees in this box
          // is exactly what the button copies.
          rEta.value = window.SpamAvenger
            .buildRegistrarShortEvidence(a) || "";
          rKitNodes.push(rEta);
          rKitNodes.push(h("p", { "class": "sf-fine" },
            "Abuse form: ",
            h("a", { href: regFormLane.url, target: "_blank",
              rel: "noopener" }, regFormLane.linkText)));
          // v1.0.78: the GoDaddy auto-fill launch pieces —
          // the launched-status line under the button, and
          // the payload reportfill.js fills from (the
          // lane's v1.0.77 slices: brand, reported domain,
          // description). The domain derivation mirrors
          // the lib's registrar evidence builders exactly.
          // Declared ahead of the button: the handler below
          // closes over both.
          var gdStatus = regKit === "godaddy"
            ? mkStashStatus("sf-godaddy-status") : null;
          var gdPayload = null;
          if (regKit === "godaddy") {
            var gdDom = "";
            try {
              gdDom = window.SpamAvenger.registrableDomain(
                  a.senderDomain || "") ||
                ((window.SpamAvenger.senderEmail(a.from)
                  .match(/@([\w.-]+)/) || [])[1] || "");
            } catch (e) {}
            gdPayload = { godaddy: {
              brand: window.SpamAvenger
                .buildFormFieldEvidence(a, "brand"),
              domain: gdDom,
              description: window.SpamAvenger
                .buildFormFieldEvidence(a,
                  "registrarDescription")
            } };
          }
          // v1.0.82: the nameabuse kits — BrandFocus and
          // Wanshang, the same outsourced reporting
          // service under per-registrar subdomains — carry
          // a stash payload too. Both lanes now link the
          // service's complaint form itself (submit.php),
          // where reportfill.js walks the form with the
          // user: it picks the spam category, fills the
          // details step, and never submits. The payload
          // is the kit's own slices — the reported domain
          // (the GoDaddy derivation above) and the short
          // evidence the box above carries. The button
          // stays copy-and-open, as the kits' notes
          // promise; the stash is written first and the
          // copy/open proceeds when the write lands (or
          // fails, or the safety timer fires) — the
          // stashThenOpen ordering discipline, without
          // its status-line side effects. The stash shape
          // below mirrors stashThenOpen's exactly, with
          // the nameabuse payload in place of GoDaddy's.
          var naPayload = null;
          if (regKit === "brandfocus" ||
              regKit === "wanshang") {
            var naDom = "";
            try {
              naDom = window.SpamAvenger.registrableDomain(
                  a.senderDomain || "") ||
                ((window.SpamAvenger.senderEmail(a.from)
                  .match(/@([\w.-]+)/) || [])[1] || "");
            } catch (e) {}
            naPayload = { nameabuse: {
              kit: regKit,
              label: regFormLane.label,
              domain: naDom,
              description: window.SpamAvenger
                .buildFormFieldEvidence(a,
                  "registrarDescription")
            } };
          }
          // 1.0.94: the Porkbun kit carries a stash
          // payload too — for reportfill's guide on the
          // CleanDNS phishing form. The payload is the
          // lane's own per-field slices — the same texts
          // the field steps below carry — plus the
          // message's day for the guide's date check,
          // plus the FULL original message (cdOriginalText
          // — capped, null when absent or oversized), so
          // the guide can attach it as the form's
          // required evidence file itself instead of
          // coaching the save-and-rename dance. The
          // reporter's email is NOT in it: the guide
          // never fills that box (the never-fill rule),
          // so it is never stashed for this form.
          var cdPayload = null;
          if (regKit === "porkbun") {
            cdPayload = { cleandns: {
              url: window.SpamAvenger
                .buildFormFieldEvidence(a, "payloadUrl"),
              description: window.SpamAvenger
                .buildFormFieldEvidence(a,
                  "cleandnsDescription"),
              brand: window.SpamAvenger
                .buildFormFieldEvidence(a, "brand"),
              headers: window.SpamAvenger
                .buildFormFieldEvidence(a, "logs"),
              body: window.SpamAvenger
                .buildFormFieldEvidence(a, "body"),
              date: window.SpamAvenger
                .buildFormFieldEvidence(a, "date"),
              original: cdOriginalText(a)
            } };
          }
          function stashNaThen(done) {
            var finished = false;
            function finish() {
              if (!finished) { finished = true; done(); }
            }
            try {
              if (typeof chrome === "undefined" ||
                  !chrome.storage || !chrome.storage.local) {
                finish();
                return;
              }
              setTimeout(finish, 800);
              chrome.storage.local.set({ pendingReport: {
                urls: (a.urls || []).slice(0, 10),
                from: a.from || "",
                subject: a.subject || "",
                ip: a.ip || "",
                server: a.host || "",
                date: a.date || "",
                sextortion: false,
                wallet: null,
                fromSpoofed: false,
                godaddy: null,
                nameabuse: (naPayload &&
                  naPayload.nameabuse) || null,
                savedAt: Date.now()
              } }, function () { finish(); });
            } catch (e) { finish(); }
          }
          // 1.0.94: stashNaThen's twin for the Porkbun
          // kit — the same write-first ordering
          // discipline (the copy/open proceeds when the
          // write lands, fails, or the safety timer
          // fires), with the cleandns payload riding
          // the stash in stashThenOpen's full shape.
          function stashCdThen(done) {
            var finished = false;
            function finish() {
              if (!finished) { finished = true; done(); }
            }
            try {
              if (typeof chrome === "undefined" ||
                  !chrome.storage || !chrome.storage.local) {
                finish();
                return;
              }
              setTimeout(finish, 800);
              chrome.storage.local.set({ pendingReport: {
                urls: (a.urls || []).slice(0, 10),
                from: a.from || "",
                subject: a.subject || "",
                ip: a.ip || "",
                server: a.host || "",
                date: a.date || "",
                sextortion: false,
                wallet: null,
                fromSpoofed: false,
                godaddy: null,
                nameabuse: null,
                aws: null,
                cloudflare: null,
                netcraft: null,
                cleandns: (cdPayload &&
                  cdPayload.cleandns) || null,
                savedAt: Date.now()
              } }, function () { finish(); });
            } catch (e) { finish(); }
          }
          var rFormBtnLabel = h("span",
            { "class": "sf-btn-label" },
            regKit === "godaddy"
              ? "Report to GoDaddy"
              : regKit === "wanshang"
              ? "Open the Wanshang abuse form"
              : regKit === "julyname"
              ? "Open the July Name abuse form"
              : "Open the " + regFormLane.label +
                " abuse form");
          var rFormBtn = h("button",
            { id: "sf-open-registrar-form",
              "class": "sf-btn-blue", "type": "button" },
            rFormBtnLabel);
          badgeTargets.registrar.els.push(rFormBtn);
          rFormBtn.addEventListener("click", function () {
            if (regKit === "godaddy") {
              // v1.0.78: stash-then-open, like the FTC and
              // Safe Browsing buttons — the launched record
              // and badge ride stashThenOpen's open() choke
              // point under the "registrar" lane, exactly
              // as this button's copy-and-open handler
              // recorded them by hand for the other kits.
              stashThenOpen(regFormLane.url, gdStatus.set,
                "registrar", gdPayload)();
              return;
            }
            // v1.0.82: for the nameabuse kits, the
            // copy/open below is wrapped as proceed() and
            // runs only after the payload stash lands —
            // see stashNaThen above. Every other kit runs
            // it directly, exactly as before.
            var proceed = function () {
            saCopyLabel(rFormBtnLabel, rEta.value,
              regKit === "julyname"
                ? "Copied! The form is open \u2014 paste into its details field (Ctrl+V or right-click \u2192 Paste)"
                : "Copied! The form is open \u2014 paste into its description field (Ctrl+V or right-click \u2192 Paste)",
              "The form is open \u2014 copy failed, click the button again");
            recordLaunched("registrar");
            applyLaunchedBadge("registrar", Date.now());
            // v1.0.98: stash the case like every other
            // form door — a plain window.open left the
            // guide on the form with nothing to load.
            stashThenOpen(regFormLane.url, function () {},
              null, {
                description: rEta.value || "",
                comments: rEta.value || "",
                evidence: rEta.value || "",
                urls: (a.urls || []).slice(0, 10)
                  .map(function (u) { return String(u); }),
                date: a.date || ""
              })({});
            };
            if (naPayload) { stashNaThen(proceed); return; }
            // 1.0.94: for the Porkbun kit, the same
            // wrap — the guide's stash lands before
            // the copy/open proceeds. The launched
            // record and badge stay inside proceed(),
            // exactly as before: the on-button chip is
            // the whole launched record, no launched
            // line.
            if (cdPayload) { stashCdThen(proceed); return; }
            proceed();
          });
          var rActions = h("div", { "class": "sf-actions" },
            rFormBtn);
          rw.appendChild(rActions);
          // v1.0.78: the GoDaddy launched-status line sits
          // under its button, like the FTC lane's.
          if (gdStatus) rw.appendChild(gdStatus.el);
          // v1.0.77: per-field steps for a registrar lane
          // that carries them (the lane's fieldsIntro +
          // fields, the hyperscaler kits' shape — GoDaddy
          // is the first registrar lane walked closely
          // enough to declare them). Same conventions as
          // the hyperscaler steps: each step names the
          // form's box, says the one thing to do with it,
          // and — when the box takes a paste — shows that
          // field's slice in its own box with its own Copy
          // button. The copy buttons are copy-only: no form
          // open, no launched record. Steps whose slice
          // can't be built (no claimed brand for the brand
          // box, no links for the URL box) are skipped
          // outright rather than shown empty.
          if (regFormLane.fields && regFormLane.fields.length) {
            var gwrap = h("div", { "class": "sf-form-fields" });
            gwrap.appendChild(h("b", null,
              "Filling in the " + regFormLane.label +
              " form, field by field"));
            if (regFormLane.fieldsIntro) {
              gwrap.appendChild(h("p", { "class": "sf-note" },
                regFormLane.fieldsIntro));
            }
            regFormLane.fields.forEach(function (gfld) {
              var gTxt = gfld.copy
                ? window.SpamAvenger
                    .buildFormFieldEvidence(a, gfld.copy)
                : null;
              if (gfld.copy && !gTxt) return; // no slice, no step
              var gBlock = h("div",
                { "class": "sf-form-field" });
              gBlock.appendChild(h("b", null,
                "For the form\u2019s \u201C" + gfld.box +
                "\u201D field"));
              if (gfld.help) {
                gBlock.appendChild(h("p",
                  { "class": "sf-fine" }, gfld.help));
              }
              if (gfld.copy) {
                var gTa = h("textarea", {});
                gTa.readOnly = true;
                gTa.value = gTxt;
                gBlock.appendChild(gTa);
                var gBtn = h("button",
                  { "class": "sf-btn-blue", "type": "button" },
                  "Copy for the " + gfld.box + " field");
                gBtn.addEventListener("click", function () {
                  saCopyLabel(gBtn, gTa.value,
                    "Copied! Paste it into the form\u2019s " +
                      gfld.box + " field (Ctrl+V or " +
                      "right-click \u2192 Paste)",
                    "Copy failed \u2014 select the box above and copy it (Ctrl+C)");
                });
                gBlock.appendChild(gBtn);
              }
              gwrap.appendChild(gBlock);
            });
            rKitNodes.push(gwrap);
          }
          // v1.0.99 panel-clarity: no "Report details"
          // accordion on the main panel (Michael's
          // Dec 25 2026 ruling) — the guide pane on the
          // registrar's form carries the field details;
          // rEta stays the button's copy source.
          regKitDisclosure = null;
        }
        // v1.0.80: a form lane whose desk still reads
        // email (the lane's emailStays — today Alibaba
        // Cloud alone) keeps the email presentation below
        // its form kit: the abuse-contact row and the
        // ready-to-send complaint, exactly as a no-lane
        // registrar renders them, with a door heading in
        // front. Form-only lanes are untouched: for them
        // the email desk is retired and none of this
        // renders.
        var regEmailStays = !!(regFormLane &&
          regFormLane.emailStays);
        if ((!regFormLane || regEmailStays) && ri.registrarAbuse) {
          // Public 1.0.72 release (internal build .73): the
          // "Copy the abuse address" button is REMOVED
          // (queued-registrar-paste-mode.md item 1, Michael's
          // call Nov 8 2026) — the address already shows in
          // this row and is auto-filled into the compose To;
          // the button was a third copy of the same fact.
          // 1.0.94 (RC14 port): on a form lane whose
          // email door stays (Alibaba), this row is the
          // email door's material inside rw — it joins
          // the kit's disclosure, the way the original extension's
          // email-fallback block does. With no
          // form lane there is no disclosure and the
          // row renders as before (in the flat case rw
          // is a detached scratch div anyway).
          details.appendChild(
            mkRow("Abuse contact", ri.registrarAbuse));
        }
        if ((!regFormLane || regEmailStays) && a.registrarComplaint) {
          // RC13: the email door is its own flat green row
          // — after the form kit's section when there is
          // one (the dual-door shape), and the lane's whole
          // render when there isn't. The abuse-contact
          // row, the "Or email it instead" heading/note,
          // the draft preview box, the standing paste
          // warning and the per-lane send-as copy are gone;
          // wireCompose owns the row's click and the badge
          // rides the row.
          var rRow = acc.actionRow("sf-sec-registrar",
            "sf-btn-green",
            "Registrar report \u2014 open in Thunderbird, just click Send",
            function () {}, "sf-registrar-compose", "");
          if (badgeTargets.registrar) {
            badgeTargets.registrar.els.push(rRow.toggle);
          } else {
            badgeTargets.registrar = { el: rRow.toggle };
          }
          placeRowAbovePid(rRow);
          wireCompose(rRow.toggle, a.registrarComplaint,
            "registrar");
        } else if ((!regFormLane || regEmailStays) && ri.registrarAbuse) {
          // No pre-written complaint, but a desk exists:
          // a one-line note in the Blocked lanes group
          // naming the desk.
          placeGateNote("Registrar report:",
            "No pre-written complaint for this registrar " +
            "\u2014 " + ri.registrarAbuse + " is the desk " +
            "to write to about the domain itself (DNS " +
            "Abuse: a domain registered to run fraud).");
        } else if (regFlat) {
          // No door at all: the facts stay in Show details.
          if (ri.registrar) {
            details.appendChild(mkRow("Domain registrar",
              ri.registrar));
          }
          if (ri.registered) {
            details.appendChild(mkRow("Domain registered",
              String(ri.registered).slice(0, 10)));
          }
          if (ri.registrant) {
            var ndParts = [ri.registrant.name, ri.registrant.org,
              ri.registrant.email]
              .filter(function (x) { return !!x; });
            if (ndParts.length) {
              details.appendChild(mkRow("Domain registrant",
                ndParts.join(", ")));
            }
          }
        }
        if (rSec) rSec.panel.appendChild(rw);
      }
      // v1.0.97 (ported from the Gmail build's 1.0.90
      // RC09): the 12321 lane — China's official spam
      // reporting center, offered when the trace
      // implicates Chinese infrastructure (the lib's
      // china12321Case names the signal it found).
      // 12321's spam lane is an email lane, not a form:
      // the original message goes to abuse@12321.cn as
      // an attachment, and their system blacklists the
      // sending IP it reads from it. Thunderbird's
      // compose path attaches the original natively
      // (tb_compose, attachRawEml — the spoof notice's
      // path), so the kit is one step here where Gmail's
      // is two. On a spoofed From the sender-domain
      // signal belongs to the victim, so only a
      // payload-domain signal may open the lane there.
      var cnCase = (window.SpamAvenger &&
        window.SpamAvenger.china12321Case)
        ? window.SpamAvenger.china12321Case(a) : null;
      if (cnCase && a.spoofDomainSuppressed &&
          cnCase.domain &&
          String(cnCase.domain).toLowerCase() ===
            String(a.senderDomain || "").toLowerCase()) {
        cnCase = null;
      }
      var cnComplaint = (cnCase &&
        window.SpamAvenger.build12321Complaint)
        ? window.SpamAvenger.build12321Complaint(a) : null;
      if (cnCase && cnComplaint) {
        // v1.0.99 respin (Michael, Dec 25 2026 late
        // live test): button only on the face — the
        // "Report to 12321" heading, the two explainer
        // notes and the draft-preview box above the
        // button said what the button says. The
        // trigger fact and who it goes to are one line
        // in the bottom fold; the draft is readable in
        // the compose.
        addLaneNote("This message points at Chinese " +
          "infrastructure: " + cnCase.domain + " \u2014 " +
          cnCase.reason + ". The 12321 report goes to " +
          cnComplaint.to + " with the original message " +
          "attached; their system reads the sending IP " +
          "from it and blacklists it.");
        var cnRow = acc.actionRow("sf-sec-12321",
          "sf-btn-green",
          "Email 12321 \u2014 open in Thunderbird, " +
          "original attached, just click Send",
          function () {}, "sf-12321-compose", "");
        badgeTargets["12321"] = { els: [cnRow.toggle] };
        placeRowAbovePid(cnRow);
        var cnBtn = cnRow.toggle;
        cnBtn.addEventListener("click", function () {
          recordLaunched("12321");
          applyLaunchedBadge("12321", Date.now());
          var api = typeof browser !== "undefined"
            ? browser : chrome;
          api.runtime.sendMessage({
            kind: "tb_compose",
            to: [cnComplaint.to],
            subject: cnComplaint.subject,
            body: cnComplaint.body,
            attachRawEml: window.__TB_ACTIVE_RAW__ || "",
            emlFilename: "original-message.txt"
          }).catch(function () {});
        });
      }
      // Public 1.0.73 release (queued-icann-escalation.md):
      // the ICANN escalation offer for THIS registrar, when
      // its report records cross the lib's trigger. Async
      // and self-contained: it reads the record store,
      // checks the dismissal memory, probes the recorded
      // domains for liveness, and appends its section to
      // the stack only when the kit is honestly offerable.
      if (!a.spoofDomainSuppressed && ri &&
          (ri.registrar || ri.registrarAbuse)) {
        try { renderIcannEscalationOffer(ri); } catch (e) {}
      }
      // v1.0.95: the spoofed-domain notice lane — a GREEN
      // email lane standing in for the suppressed website
      // host and registrar lanes when the From domain is
      // proven spoofed and publishes no SPF/DMARC. The
      // notice opens a compose directly (tb_compose, the
      // Google-report button's path) so the raw message
      // rides along as original-message.txt — the letter
      // says it is attached, so it is. The lane records
      // its launch like every green lane.
      if (notice) {
        // v1.0.99 respin (Michael, Dec 25 2026 late
        // live test, mmmgroup specimen): button only
        // on the face. The "Notify the spoofed domain
        // \u2014 ready to send" heading, the goes-to line
        // and the monospace draft-preview box above
        // the button are deleted \u2014 the button says
        // it, and the draft is readable in the compose
        // it opens. Who it goes to is one short line
        // in the bottom fold (the GoDaddy deflector
        // hint rides there too); the generated compose
        // is unchanged, full draft, same recipients.
        if (noticePlan.ownerEmail) {
          addLaneNote("The spoofed-domain notice goes " +
            (noticePlan.registrarAbuse
              ? "to the domain's registrar (" +
                noticePlan.registrarAbuse + ") and to "
              : "to ") +
            "the owner (" + noticePlan.ownerEmail +
            "), at the " +
            (noticePlan.ownerRoute ===
                "the domain's DMARC record"
              ? "contact address the domain publishes " +
                "for mail problems."
              : "address found in " +
                (noticePlan.ownerRoute ===
                    "registration record"
                  ? "the domain's registration record."
                  : "the domain's own website.")));
        } else {
          addLaneNote("The spoofed-domain notice goes " +
            "to the domain's registrar (" +
            noticePlan.registrarAbuse + ") alone \u2014 " +
            "no reachable address for the domain's " +
            "owner was found, and the registrar can " +
            "pass it on.");
        }
        if (noticePlan.registrarAbuse &&
            /@godaddy\.com$/i.test(noticePlan.registrarAbuse)) {
          addLaneNote("GoDaddy does not monitor its " +
            "abuse mailbox \u2014 it sends reporters to " +
            "its Abuse Reporting Form instead, and its " +
            "WHOIS page for a domain carries a form for " +
            "contacting the domain's owner. The email " +
            "is still worth sending for the record; the " +
            "forms are where action comes from.");
        }
        var nRow = acc.actionRow("sf-sec-spoofnotice",
          "sf-btn-green",
          "Notify the spoofed domain \u2014 open in " +
          "Thunderbird, just click Send",
          function () {}, "sf-spoofnotice-compose", "");
        badgeTargets.spoofnotice = { els: [nRow.toggle] };
        placeRowAbovePid(nRow);
        nRow.toggle.addEventListener("click", function () {
          recordLaunched("spoofnotice");
          applyLaunchedBadge("spoofnotice", Date.now());
          var api = typeof browser !== "undefined"
            ? browser : chrome;
          api.runtime.sendMessage({
            kind: "tb_compose",
            to: notice.to.slice(),
            subject: notice.subject,
            body: notice.body,
            attachRawEml: window.__TB_ACTIVE_RAW__ || "",
            emlFilename: "original-message.txt"
          }).catch(function () {});
        });
      }
      // v1.0.95: false registration data on the SENDER
      // domain — the same leg the payload rows carry,
      // standing under the registrar section as its own
      // block. Never on a suppressed (spoofed) domain:
      // that registration belongs to a bystander, and
      // spoofed legitimate domains are out of this lane's
      // scope by its spec.
      if (!a.spoofDomainSuppressed && ri && ri.registrant &&
          window.SpamAvenger.whoisInaccuracyFindings) {
        var sFindings = window.SpamAvenger
          .whoisInaccuracyFindings(ri, a.senderRegistrantEmailMx);
        if (sFindings.length) {
          var sSec = acc.section("sf-sec-whois-sender",
            "sf-btn-blue",
            "Registration data \u2014 report false data to ICANN");
          placeAbovePid(sSec);
          var sw = h("div", { "class": "sf-complaint" });
          sw.appendChild(whoisLegEl(
            (window.SpamAvenger.registrableDomain
              ? window.SpamAvenger.registrableDomain(
                  a.senderDomain || "")
              : a.senderDomain) || a.senderDomain || "",
            ri, sFindings,
            String(a.senderDomain || "") + "|whois"));
          sSec.panel.appendChild(sw);
        }
      }
      // v1.0.71 fix: preset the website/registrar badges from
      // stored history. This render runs asynchronously (the
      // domain trace is a network promise), long after the main
      // render's preset callback, so it loads the record itself.
      // Public 1.0.72: linkhost presets here too — its section
      // renders in this same async pass.
      var domainHistStore = saStorageLocal();
      saLoadLaunched(domainHistStore, msgKey, function (rec) {
        if (!rec) return;
        ["website", "registrar", "linkhost", "spoofnotice",
         "12321", "account"]
        .forEach(function (lane) {
          if (typeof rec[lane] === "number") {
            applyLaunchedBadge(lane, rec[lane]);
          }
        });
      });
    }

    // Public 1.0.73 release (queued-icann-escalation.md):
    // the ICANN escalation kit. Offered in-panel when this
    // message's registrar has collected enough un-actioned
    // reports (lib icannEscalationTrigger: 3+ distinct
    // domains, the oldest 7+ days old) and at least one of
    // the reported sites is still live — a dead site is a
    // registrar (or a host) that acted, and escalating over
    // it would be filing a false premise. The kit is two
    // downloads (the bulk CSV in the exact shape ICANN's
    // form accepted from Michael by hand, and an evidence
    // file) plus the compliance form itself, with the
    // form's front-door selections spelled out. Dismissing
    // parks the offer for this registrar until its count
    // grows past the count at dismissal.
    function renderIcannEscalationOffer(ri) {
      var SA = window.SpamAvenger;
      if (!SA || !SA.icannEscalationTrigger ||
          !SA.icannRegistrarKey) return;
      var key = SA.icannRegistrarKey(ri);
      if (!key) return;
      var store = saStorageLocal();
      if (!store) return;
      store.get(SA_REGISTRAR_REPORTS_KEY, function (res) {
        if (sfCurrentMsgKey !== msgKey) return; // stale render
        var records = (res && res[SA_REGISTRAR_REPORTS_KEY]) || [];
        var trig = SA.icannEscalationTrigger(records, key,
          Date.now());
        if (!trig) return;
        store.get(SA_ICANN_DISMISSED_KEY, function (res2) {
          if (sfCurrentMsgKey !== msgKey) return;
          var dismissed =
            (res2 && res2[SA_ICANN_DISMISSED_KEY]) || {};
          if (typeof dismissed[key] === "number" &&
              trig.count <= dismissed[key]) return;
          var checks = trig.domains.map(function (d) {
            return saProbeSiteHost(d).then(function (r) {
              return (r && r.outcome === "response") ? d : null;
            }).catch(function () { return null; });
          });
          Promise.all(checks).then(function (live) {
            if (sfCurrentMsgKey !== msgKey) return;
            var liveDomains = live.filter(function (d) {
              return !!d;
            });
            if (!liveDomains.length) return;
            var sec = acc.section("sf-sec-icann", "sf-btn-blue",
              "ICANN escalation \u2014 this registrar " +
              "isn't acting");
            stack.appendChild(sec.toggle);
            stack.appendChild(sec.panel);
            var w = h("div", { "class": "sf-complaint" });
            w.appendChild(h("p", { "class": "sf-note" },
              "You've reported " + trig.count + " domains " +
              "to " + (ri.registrar || ri.registrarAbuse) +
              " through Spam Avenger, the oldest filed " +
              saFormatWhen(trig.oldestTs) + ", and " +
              (liveDomains.length === 1
                ? "its site is"
                : liveDomains.length + " of the sites are") +
              " still live. When a registrar doesn't act, " +
              "ICANN Contractual Compliance is the " +
              "escalation. The button below downloads the " +
              "two files the form needs and opens it."));
            w.appendChild(h("p", { "class": "sf-note" },
              h("b", null, "On the ICANN form, choose:"),
              h("br"),
              "Complaint type: the \u201cabuse report " +
              "filed / registrar did not take reasonable " +
              "steps\u201d option \u2014 the form lists it " +
              "as an abuse report the registrar failed to " +
              "act on.", h("br"),
              "Activity types: Spam, Pharmaceutical, and " +
              "Fraudulent / deceptive practices \u2014 tick " +
              "what matches the domains.", h("br"),
              "Complainant: " +
              (signedInAccountName() || "your own name") +
              ", reporting from the email address on this " +
              "account.", h("br"),
              "Attachments: the CSV and the evidence file " +
              "the button downloads."));
            var kitBtn = h("button",
              { "class": "sf-btn-blue", "type": "button" },
              "Download the ICANN files & open the form");
            kitBtn.addEventListener("click", function () {
              saDownloadText("icann-domains.csv",
                SA.buildIcannDomainCsv(liveDomains));
              var ev = SA.buildIcannEvidence(a, {
                registrar: ri.registrar || "",
                registrarAbuse: ri.registrarAbuse || "",
                domains: liveDomains,
                count: trig.count,
                oldestTs: trig.oldestTs
              });
              saDownloadText("icann-evidence.txt", ev || "");
              window.open(ICANN_ESCALATION_URL, "_blank",
                "noopener");
            });
            w.appendChild(h("div", { "class": "sf-actions" },
              kitBtn));
            var dismissBtn = h("button",
              { "class": "sf-btn", "type": "button" },
              "Don't show this for this registrar");
            dismissBtn.addEventListener("click", function () {
              var st = saStorageLocal();
              if (st) {
                st.get(SA_ICANN_DISMISSED_KEY, function (r3) {
                  var dmap =
                    (r3 && r3[SA_ICANN_DISMISSED_KEY]) || {};
                  dmap[key] = trig.count;
                  var payload = {};
                  payload[SA_ICANN_DISMISSED_KEY] = dmap;
                  st.set(payload, function () {});
                });
              }
              try { sec.toggle.remove(); } catch (e) {}
              try { sec.panel.remove(); } catch (e) {}
            });
            w.appendChild(h("div", { "class": "sf-actions" },
              dismissBtn));
            sec.panel.appendChild(w);
          });
        });
      });
    }
    // v1.0.95: the PAYLOAD DOMAINS section — every distinct
    // domain the message's links point at, each carrying
    // the registrar + host lanes the sender gets (lib
    // tracePayloadDomains builds the rows; this renders
    // them). It renders when the payload trace lands, above
    // the PID section, under the same staleness guard as
    // every async section. The redirect walk runs
    // only for a link the user clicks (v1.0.99,
    // per-link permission after ATN rejected 1.0.98's
    // automatic walk), gated by the network-lookups
    // opt-in; each link is listed with its own
    // button and nothing is fetched on panel open.
    // The walk itself just records hops in
    // the background worker (nothing rendered, nothing
    // executed), and its finds are traced and slotted
    // into the same row sequence where their
    // redirector stood (the v1.0.98 flatten — a found
    // destination is an ordinary payload domain; the
    // provenance/chain text lives in the evidence,
    // not on the panel). A walk that ends on a major platform
    // renders as a lane-less decoy row.
    // The payload buttons do not join the launched-stamp
    // system in this build (no SA_LANES entry): the rows
    // are per-domain and several can launch from one
    // section; the stamps stay with the named lanes.
    function payloadCompose(btn, complaint, onLaunch) {
      btn.addEventListener("click", function () {
        var plan = window.SpamAvenger.fitGivenComplaint(
          accountIndex(), complaint);
        if (!plan) return;
        if (plan.mode === "paste") {
          var swapEl = btn.querySelector(".sf-btn-label") || btn;
          saCopyLabel(swapEl, plan.complaint.body,
            "Copied! Paste into the email (Ctrl+V), then Send",
            "Copy failed \u2014 click again to re-copy, then paste (Ctrl+V)");
        }
        // RC14: the stamp fires at the moment the compose
        // opens, so a failed fit never stamps.
        if (onLaunch) onLaunch();
        window.open(plan.url, "_blank", "noopener");
      });
    }
    // RC15/RC16: a payload Cloudflare button — explainer +
    // button only (no evidence textarea; the guide on the
    // form carries the text). The button copies AND
    // stashes the built evidence STRING, and carries the
    // \u2713 + time chip from the render-scoped
    // payloadLaunched map under "<domain>|cloudflare"
    // (one Cloudflare key per row).
    function payloadCfCopyOpen(btn, labelEl, evidence, pd) {
      var cfLaunchKey = (pd.domain || "") + "|cloudflare";
      btn.addEventListener("click", function () {
        var cfNow = Date.now();
        payloadLaunched[cfLaunchKey] = cfNow;
        saBadgeOnElement(btn, "payload", cfNow, false);
        saCopyLabel(labelEl, evidence,
          "Copied! The form is open \u2014 the guide " +
            "there fills its evidence boxes",
          "The form is open \u2014 the guide there " +
            "fills its evidence boxes");
        var cfPhish = a.bucket === "fraud";
        stashThenOpen(cfPhish
          ? "https://abuse.cloudflare.com/phishing"
          : "https://abuse.cloudflare.com/",
          function () {}, null, {
            description: evidence,
            comments: evidence,
            evidence: evidence,
            // Guide-content audit centering: the
            // generic fields name this row's page,
            // never the message's redirector link or
            // the sender's address.
            urls: pd.url ? [pd.url] : [],
            ip: "",
            server: "",
            cloudflare: {
              urls: pd.url ? [pd.url] : [],
              comments: "",
              evidence: evidence,
              category: cfPhish ? "phishing" : "general",
              domain: pd.domain || ""
            }
          })({});
      });
      var cfPrior = payloadLaunched[cfLaunchKey];
      if (cfPrior) saBadgeOnElement(btn, "payload", cfPrior, false);
    }
    // v1.0.96 (RC01): the AWS guide payload for the
    // payload section's doors — the same slices the
    // sender-IP kit stashes for the AWS form (the
    // complete header and body for the wizard's big
    // box, the message's links for its URL box, the
    // short facts narrative for Comments). Callers in
    // payloadRowEl build it at render time and hand it
    // to payloadCopyOpen as the guideExtra argument —
    // the payloadCdCopyOpen pattern (precomputed by the
    // caller, never built inside the click handler).
    function payloadAwsGuideExtra(pd) {
      var SAw = window.SpamAvenger;
      // v1.0.98 guide-content audit (Dec 21 2026): the
      // AWS guide's URL box and Comments center THIS
      // row's page, not the message's link list and
      // the sender-frame narrative — a payload page
      // hosted on AWS behind a redirector was
      // reported to AWS as the redirector's URL with
      // "originating from your network" sender text.
      // The row's own form evidence is the host-frame
      // comments; the sender slice is the fallback
      // only when the row built none.
      var rowEvidence = pd
        ? (pd.hostFormEvidence ||
           pd.platformFormEvidence || "") : "";
      return { aws: {
        headerBody: SAw.buildFormFieldEvidence
          ? SAw.buildFormFieldEvidence(a, "headersBody") || ""
          : "",
        urls: (pd && pd.url) ? [pd.url]
          : (a.urls || []).slice(0, 10)
              .map(function (u) { return String(u); }),
        comments: rowEvidence ||
          (SAw.buildFormFieldEvidence
            ? SAw.buildFormFieldEvidence(a, "description") || ""
            : "")
      } };
    }
    function payloadCopyOpen(btn, labelEl, ta, url, guideExtra,
        center) {
      btn.addEventListener("click", function () {
        saCopyLabel(labelEl, ta.value,
          "Copied! The form is open \u2014 paste it in " +
            "(Ctrl+V or right-click \u2192 Paste)",
          "The form is open \u2014 copy failed, " +
            "click the button again");
        var isGuideUrl = String(url || "").indexOf("abuse.cloudflare.com") !== -1 || String(url || "").indexOf("cloud_platform_report") !== -1;
        // v1.0.98 (Michael's button test, Dec 21 2026):
        // EVERY payload form door stashes the case, not
        // only the guide-backed ones — the Alibaba and
        // OVHcloud doors opened plain, so their forms
        // had no guide case and no evidence to paste
        // from. The stash carries the evidence text;
        // reportfill's guide pane on the form reads it.
        if (typeof stashThenOpen === "function") {
          // v1.0.98 guide-content audit (Dec 21 2026):
          // the stash centers the row's reported page.
          // It used to carry the message's link list
          // (the redirector first) and, through
          // stashThenOpen's defaults, the sender's IP —
          // so any guide consumer reading the generic
          // fields centered the redirector/sender on a
          // destination lane's form. Callers pass the
          // row's center; ip/server clear outright.
          var pUrls = (center && center.urls &&
              center.urls.length)
            ? center.urls.slice(0, 10)
            : (a.urls || []).slice(0, 10)
                .map(function (u) { return String(u); });
          var extras = {
            description: ta.value,
            comments: ta.value,
            evidence: ta.value,
            urls: pUrls,
            ip: "",
            server: "",
            date: a.date || ""
          };
          if (isGuideUrl) {
            extras.cloudflare = {
              urls: pUrls,
              comments: ta.value,
              evidence: ta.value,
              category: a.bucket === "fraud" ? "phishing" : "general",
              domain: ""
            };
          }
          // v1.0.96 (RC01): a caller-supplied guide
          // payload (aws / godaddy / nameabuse) rides
          // the stash under its own key — before this,
          // those doors opened their forms with no
          // case stashed and the guides stood down.
          if (guideExtra) {
            Object.keys(guideExtra).forEach(function (k) {
              extras[k] = guideExtra[k];
            });
          }
          stashThenOpen(url, function () {}, null, extras)({});
        } else {
          window.open(url, "_blank", "noopener");
        }
        try { if (typeof saBadgeOnElement === "function") saBadgeOnElement(btn, saLaunchedText(Date.now())); } catch (e) {}
      });
    }
    // v1.0.95: the false-WHOIS leg (shared by the payload
    // rows and the sender-domain block) — ONE blue
    // button that copies the assembled facts and opens
    // ICANN's RDDS Inaccuracy form, with the findings
    // (each false field, its value, and why it is
    // false) and the guide in a collapsed Details
    // disclosure (findings off the face per Michael's
    // Dec 21 2026 fact-row ruling). Blue with \u2197:
    // it is a form lane.
    // The button carries the \u2713 + time chip from
    // payloadLaunched under launchKey, like the rows'
    // other legs.
    function whoisLegEl(domain, registrarInfo, findings,
                        launchKey) {
      var SA = window.SpamAvenger;
      var w = h("div", null);
      // v1.0.98 heading purge (Michael's ruling, Dec 21
      // 2026): same pattern as the Registrar/Host legs
      // — no standalone sub-label; the leg word rides
      // the details fold's label below.
      var findingNodes = findings.map(function (f) {
        return h("p", { "class": "sf-note" },
          h("b", null, f.field + ": "),
          String(f.value || "") + " \u2014 " + f.problem);
      });
      var facts = SA.buildWhoisInaccuracyFacts
        ? SA.buildWhoisInaccuracyFacts(domain, registrarInfo,
            findings)
        : "";
      var wBtnLabel = h("span", { "class": "sf-btn-label" },
        "Copy the facts & open the ICANN RDDS " +
        "Inaccuracy form \u2197");
      var wBtn = h("button", { "class": "sf-btn-blue",
        "type": "button" }, wBtnLabel);
      wBtn.addEventListener("click", function () {
        var now = Date.now();
        payloadLaunched[launchKey] = now;
        saBadgeOnElement(wBtn, "payload", now, false);
        saCopyLabel(wBtnLabel, facts,
          "Copied! The form is open \u2014 paste the " +
            "facts into its details field (Ctrl+V)",
          "The form is open \u2014 copy failed, " +
            "click the button again");
        window.open("https://icann.org/wicf", "_blank",
          "noopener");
      });
      var wPrior = payloadLaunched[launchKey];
      if (wPrior) saBadgeOnElement(wBtn, "payload", wPrior, false);
      w.appendChild(h("div", { "class": "sf-actions" }, wBtn));
      var guideNodes = findingNodes.slice();
      guideNodes.push(h("p", { "class": "sf-note" },
        "ICANN's RDDS Inaccuracy form is where false " +
        "registration data is reported. The button " +
        "copies the facts; on the form, paste them into " +
        "the details field and name the data element " +
        "each one concerns. Your own details are never " +
        "filled in for you \u2014 enter only what the form " +
        "requires of a reporter, or use its anonymous " +
        "route where it offers one."));
      guideNodes.push(h("p", { "class": "sf-note" },
        "What counts as false here: a registrant email " +
        "whose domain publishes no mail servers, a phone " +
        "number in a known-dead pattern, an address that " +
        "is placeholder text, or a postal code that " +
        "cannot belong to its stated country. " +
        "Privacy-protected or redacted data is never " +
        "reported \u2014 shielding is not an inaccuracy, " +
        "and non-response by a registrant is not " +
        "evidence of anything."));
      // v1.0.98 (Michael's ruling, Dec 21 2026): the
      // "Registration data — click for details" fold is
      // DELETED with the Registrar/Host folds — it only
      // recited the findings the button copies into the
      // ICANN form. The button stands alone.
      return w;
    }
    // 1.0.94 (port of the original extension's helper, its
    // RC02/RC03 chrome): ONE bare-text disclosure in
    // the "Report details — click for details" shape —
    // caret + label toggle, body display:none at
    // build. The original extension's RC14 clutter pass uses
    // it to carry a form kit's material (explainer
    // boxes, evidence box, form link, per-field steps,
    // email-fallback block) under the kit's action
    // button; the sender-side kits below use it the
    // same way. NOTHING about the moved content
    // changes — same nodes, same text, same order
    // inside the disclosure.
    function payloadKitAccordion(nodes, idSuffix, label) {
      var caret = h("span", { "class": "sf-acc-caret" },
        "\u25B8");
      var bodyId = "sf-payload-details-" + idSuffix;
      var body = h("div", { "class": "sf-fallback-body",
        "id": bodyId });
      body.style.display = "none";
      var toggle = h("button", {
          "class": "sf-fallback-toggle",
          "type": "button",
          "aria-expanded": "false",
          "aria-controls": bodyId
        }, caret, label || "Report details \u2014 click for details");
      toggle.addEventListener("click", function () {
        var open = body.style.display !== "none";
        body.style.display = open ? "none" : "";
        caret.textContent = open ? "\u25B8" : "\u25BE";
        toggle.setAttribute("aria-expanded",
          open ? "false" : "true");
      });
      nodes.forEach(function (n) { body.appendChild(n); });
      return h("div", { "class": "sf-fallback-wrap" },
        toggle, body);
    }
    // 1.0.94 (port of the original extension's 1.0.89-RC05/
    // RC06 door): the payload Registrar leg's Porkbun
    // button. The shared payloadCopyOpen is copy-and-
    // open; its stash carries only the generic fields
    // (plus a caller-supplied guide payload since
    // v1.0.96 RC01) — a CleanDNS form opened from there
    // would give the guide nothing to read. This
    // door keeps the copy exactly, then opens the form
    // through stashThenOpen with the cleandns payload
    // riding, so the write lands before the tab. The
    // payload is PRECOMPUTED by the caller
    // (payloadRowEl, where SA is in scope) at render
    // time and arrives as a plain argument — the
    // RC06 lesson: computing the slices inside the
    // click handler, in a scope with no SA, threw
    // after the copy and before the open, and the
    // form never opened. No reporter email is ever in
    // the payload — the guide never fills that box
    // (the never-fill rule), so it is never stashed
    // for this form, from any door.
    // v1.0.98: copy fallback for evidence whose box no
    // longer renders (the leg details folds are deleted
    // — Michael's Dec 21 2026 ruling). A temporary box
    // carries the text for the select-and-copy path when
    // the clipboard API is unavailable; it is removed
    // immediately after.
    function saCopyTextFallback(text) {
      try {
        var tmp = h("textarea", {});
        tmp.value = text || "";
        tmp.style.position = "fixed";
        tmp.style.left = "-9999px";
        document.body.appendChild(tmp);
        tmp.focus();
        tmp.select();
        var ok = document.execCommand("copy");
        tmp.remove();
        return !!ok;
      } catch (e) { return false; }
    }
    function payloadCdCopyOpen(btn, labelEl, ta, cdPayload,
        lane) {
      btn.addEventListener("click", function () {
        saCopyLabel(labelEl, ta.value,
          "Copied! The form is open \u2014 the guide " +
            "there fills its boxes",
          "The form is open \u2014 the guide there " +
            "fills its boxes");
        stashThenOpen(lane.url, function () {}, null, {
          cleandns: cdPayload,
          description: ta.value || "",
          comments: ta.value || "",
          evidence: ta.value || "",
          // Guide-content audit centering (see
          // payloadCopyOpen): the row's page, no
          // sender address in the generic fields.
          urls: cdPayload && cdPayload.url
            ? [cdPayload.url] : [],
          ip: "",
          server: ""
        })({});
      });
    }
    function payloadEmailBlock(complaint, launchKey,
        recipient) {
      // RC14: the block is the action button + the
      // standing paste warning. The Abuse-contact row and
      // the draft preview textarea are gone (the draft is
      // read in the compose), and the per-block send-as
      // copy goes with them (the note renders once at the
      // top of the panel). The \u2713 + time chip rides
      // the button, render-scoped in payloadLaunched under
      // launchKey ("<domain>|registrar" / "<domain>|host")
      // \u2014 no launched line (RC15).
      // v1.0.95 (Gmail interface port, §20): the paste
      // element is DELETED from the block, not collapsed.
      // The prediction runs before the button is built
      // (pasteWarnEl answers "will this paste?" — the
      // element itself never renders), and the label
      // carries the whole instruction: in paste mode it
      // names the keystrokes. The RC14 steps text renders
      // nowhere in the block now.
      var w = h("div", null);
      var paste = pasteWarnEl(complaint);
      // v1.0.98 (Michael's ruling, Dec 21 2026, walking
      // Gmail RC10): the generic green button did not say
      // who the email goes to — "if it could have more
      // information on it that would be good." The button
      // now names its recipient, keeping the keystroke
      // instruction.
      var btn = h("button", { "class": "sf-btn-green",
        "type": "button" },
        h("span", { "class": "sf-btn-label" },
          // v1.0.99 panel-clarity: name the site too —
          // "Email Cloudflare, Inc." alone never said
          // which domain the complaint is about.
          "Email " + (recipient || "the abuse desk") +
          (launchKey && launchKey.split("|")[0]
            ? " about " + launchKey.split("|")[0] : "") +
          " \u2014 open in Thunderbird, " + (paste
            ? "Ctrl+A, Ctrl+V, Send"
            : "just click Send")));
      payloadCompose(btn, complaint, function () {
        var now = Date.now();
        payloadLaunched[launchKey] = now;
        saBadgeOnElement(btn, "payload", now, false);
      });
      w.appendChild(h("div", { "class": "sf-actions" }, btn));
      var prior = payloadLaunched[launchKey];
      if (prior) saBadgeOnElement(btn, "payload", prior, false);
      return w;
    }
    function payloadRowEl(pd) {
      var SA = window.SpamAvenger;
      var wrap = h("div", { "class": "sf-payload-row",
        "data-domain": pd.domain });
      var key = pd.domain.replace(/[^a-z0-9]+/gi, "-");
      // v1.0.95 (Gmail interface port, §20): a row with
      // nothing to act on is a COLLAPSED one-liner — the
      // toggle names the domain ("<domain> — click for
      // details") and the note rides inside it; no
      // standalone domain line stands over a bare note.
      // The redirect provenance sentence + defanged
      // chain are DELETED from the panel (Michael's
      // ruling, Dec 21 2026, walking the RC08 panel:
      // under the domain "a little explanation behind
      // the redirected blah, blah, blah... Shit people
      // don't give a shit about"). Panel display only:
      // complaint drafts and evidence keep the chain
      // and provenance exactly as they are. Note text
      // byte-untouched.
      // v1.0.96 (RC03): legged rows no longer carry a
      // standalone domain heading either — each lane
      // heading is the one combined line "<domain> —
      // <Lane>" (RC02's block header + bare lane labels
      // still split domain and lane across two lines,
      // the owner's original complaint), and dressing
      // rows return null before any of this (below).
      // v1.0.99 panel-diet (Michael, Dec 25 2026
      // 22:41 MST): no-lane explanations leave the
      // face for the Blocked lanes sub-block — the
      // dressing/redirector precedent. Covered,
      // furniture and benign rows fold there as one
      // labeled line each and render nothing here.
      if (pd.coveredBySender) {
        addBlockedNote(h("p", { "class": "sf-note" },
          h("b", null, pd.domain),
          " \u2014 the sender\u2019s own domain; its " +
          "registrar and host lanes are the ones " +
          "above, nothing duplicated here"));
        return null;
      }
      // v1.0.98 (link-type fix): a furniture-only row —
      // the domain appears in the message only as an
      // image/media source or a structural reference,
      // never as a page the message sends its readers
      // to. The engine built it no lanes; say so plainly
      // instead of letting its first URL stand under an
      // "Advertised in the message" line.
      if (pd.furnitureOnly) {
        addBlockedNote(h("p", { "class": "sf-note" },
          h("b", null, pd.domain),
          " \u2014 page furniture only (an image or " +
          "structural reference), not a page the " +
          "message sends readers to; no complaint " +
          "prepared"));
        return null;
      }
      if (pd.benign) {
        // WhatsApp destination: the generic decoy
        // one-liner is not the truth here — the link
        // abuses click-to-chat, and the fold says so.
        if (isWhatsAppDomain(pd.domain) ||
            isWhatsAppDomain(pd.host)) {
          addWhatsAppBlockedNote(pd.domain);
          return null;
        }
        if (pd.popular || isPopularDomain(pd.host) ||
            isPopularDomain(pd.domain)) {
          addPopularBlockedNote(pd.domain);
          return null;
        }
        addBlockedNote(h("p", { "class": "sf-note" },
          h("b", null, pd.domain),
          " \u2014 a major platform, the link\u2019s " +
          "decoy destination; no complaint prepared"));
        return null;
      }
      // v1.0.96 (RC01): the brand-tracker stand-down —
      // when the row's links ride a first-party brand
      // tracker (the brand's own email-tracking domain,
      // abused as a click wrapper), the registrar and
      // host takedown legs below do not render.
      // v1.0.96 (RC02): the stand-down is the general
      // DRESSING rule now (the lib's dressingForUrls):
      // a payload domain the phish merely links through
      // or at — a brand tracker, a link-protection
      // wrapper (Trend Micro's urlprotect), or a major
      // platform's page (LinkedIn, Facebook) — is not
      // the host of the phish and did not send the spam,
      // so the Registrar, Host, Platform and WHOIS legs
      // do not render for it.
      // v1.0.96 (RC03): a dressing row no longer renders
      // in the payload list AT ALL. RC02 stood a full
      // paragraph box in the list for each one; the
      // owner's live test found three of them eating the
      // section's real estate and confusing the flow (a
      // dressing box sat directly above the redirect-
      // walk box). The row now folds into the Blocked
      // lanes group as ONE compact line — domain plus
      // its dressing kind — and this function returns
      // null; the two call sites append only non-null
      // rows. The group starts collapsed (the standing
      // grammar for anything with nothing to act on),
      // and it exists because these lines are in it even
      // when no other blocked note stands.
      var dressingHit = SA.dressingForUrls
        ? SA.dressingForUrls(pd.urls && pd.urls.length
            ? pd.urls : (pd.url ? [pd.url] : []))
        : (SA.brandTrackerForUrls
            ? (function () {
                var th = SA.brandTrackerForUrls(
                  pd.urls && pd.urls.length
                    ? pd.urls : (pd.url ? [pd.url] : []));
                return th ? { name: th.brand, kind: "tracker",
                              host: th.host } : null;
              })()
            : null);
      if (dressingHit) {
        if (dressingHit.name === "WhatsApp") {
          addWhatsAppBlockedNote(pd.domain);
          return null;
        }
        addBlockedNote(h("p", { "class": "sf-note" },
          h("b", null, pd.domain),
          " \u2014 " + dressingHit.kind + " dressing, " +
          "no complaint prepared"));
        return null;
      }
      // v1.0.97 (ported from the Gmail build's 1.0.90
      // release): the redirect stand-down — the walk
      // proved this domain only redirects (the owner's
      // tinyurl.com case, Dec 21 2026, found on this
      // build's panel: the lanes were aimed at the
      // shortener, and the shortener is never the
      // target). The lib stood the row's lanes down
      // (applyRedirectStandDown); the destination's own
      // row carries them. Like a dressing row, this row
      // folds into Blocked lanes as one compact line and
      // renders nothing here.
      if (pd.redirectsTo) {
        // v1.0.98 (Michael's ruling, Dec 21 2026, walking
        // Gmail RC10): the note used to end "no complaint
        // prepared" — misleading, because a complaint IS
        // prepared, for the destination. The line now
        // names where the complaint goes.
        // v1.0.99 respin (WhatsApp specimen): when the
        // destination itself stood down — WhatsApp
        // click-to-chat, another dressing platform, a
        // benign major platform — no complaint goes
        // there, and the note must not say one does.
        var destDom = pd.redirectsTo.domain;
        if (isWhatsAppDomain(destDom)) {
          addWhatsAppBlockedNote(pd.domain,
            " redirects to " + destDom + " \u2014 ");
          return null;
        }
        var destStoodDown = false;
        var destPopular = false;
        try {
          destPopular = !!(
            SA.isPopularHost &&
            SA.isPopularHost(
              (SA.hostOfUrl && pd.redirectsTo.targetUrl
                ? SA.hostOfUrl(pd.redirectsTo.targetUrl)
                : destDom)));
          destStoodDown = destPopular || !!(
            (SA.dressingForUrls &&
             SA.dressingForUrls(
               [pd.redirectsTo.targetUrl ||
                ("https://" + destDom + "/")])) ||
            (SA.isBenignRedirectDomain &&
             SA.isBenignRedirectDomain(destDom)));
        } catch (e) {}
        if (destPopular) {
          addPopularBlockedNote(pd.domain,
            " redirects to " + destDom + " \u2014 ");
          return null;
        }
        if (destStoodDown) {
          addBlockedNote(h("p", { "class": "sf-note" },
            h("b", null, pd.domain),
            " redirects to " + destDom +
            " \u2014 a major platform; no complaint " +
            "prepared for it"));
          return null;
        }
        addBlockedNote(h("p", { "class": "sf-note" },
          h("b", null, pd.domain),
          " redirects to " + destDom +
          ", complaint goes to " + destDom));
        return null;
      }
      // v1.0.99 respin (popularity stand-down, Dec 26
      // 2026): a popular legitimate destination/link
      // domain (Tranco top-5,000 — telegram.org,
      // paypal.com) folds into Blocked lanes with the
      // reason; no registrar/host/platform lane and no
      // "report this one" heading, reached directly or
      // as a walk destination. Tenant platform rows
      // are exempt inside isPopularHost and never land
      // here. The row's walk button still stands (a
      // popular shortener like bit.ly must stay
      // walkable to its real destination).
      if (!pd.platform &&
          (pd.popular || isPopularDomain(pd.host) ||
           isPopularDomain(pd.domain))) {
        addPopularBlockedNote(pd.domain);
        return null;
      }
      // v1.0.99 panel-diet (Michael, Dec 25 2026
      // 22:41 MST live test): "Site the link points
      // to: <domain>" headings are DELETED from the
      // face — the buttons already name the domain.
      // Only a walked destination keeps its heading,
      // "Real destination site: X — report this
      // one" (New-tagged; saSplitPayloadLegs repeats
      // it on each split leg via data-heading).
      if (pd.viaRedirect) {
        var domainHeading = "Real destination site: " +
          pd.domain + " \u2014 report this one";
        wrap.setAttribute("data-heading", domainHeading);
        if (pd.__saNew) wrap.setAttribute("data-new", "1");
        var headEl = h("b",
          { "class": "sf-leg-heading sf-domain-heading" });
        if (pd.__saNew) {
          headEl.appendChild(h("span",
            { "class": "sf-new-tag" }, "New"));
        }
        headEl.appendChild(
          document.createTextNode(domainHeading));
        wrap.appendChild(headEl);
      }
      // v1.0.98 panel cleanup (Michael's ruling, Dec
      // 21 2026): ONE heading per domain; the legs
      // under it are sub-labels (Platform / Registrar /
      // Host / Netcraft), not "<domain> — <leg>"
      // repeated on every leg. The provenance sentence,
      // defanged chain and role line ("Redirects lead
      // here" and kin) that stood under the heading
      // are DELETED from the panel (his later Dec 21
      // ruling, quoted above). The lib's
      // payloadDomainRole stays for the evidence
      // builders; the panel no longer renders it.
      // v1.0.98 heading purge (his ruling later Dec 21
      // 2026, walking Gmail RC09): the domain heading
      // line itself is DELETED too — "Don't think we
      // need the payload domains where the links lead
      // text. I don't think we need the domain name."
      // Payload rows render with no domain heading;
      // panel display only — complaint/evidence
      // content is unchanged. (The collapsed
      // covered/furniture/benign one-liners above keep
      // their "<domain> — click for details" fold
      // label: that label is the row's only surface.)
      // --- the platform leg (v1.0.96) ---
      // A platform row (lib platformForHost marked it in
      // the trace) renders INSTEAD of the registrar leg:
      // the registrar of a platform domain is the
      // platform's corporate registrar and cannot act on
      // a tenant, so no registrar complaint, form kit or
      // email block exists for the row. What stands here
      // is the one-line tenant truth and the platform's
      // own abuse lane — the hyperscaler form kit
      // (Google Cloud / AWS / Azure, the desks the form
      // lanes already drive) with the payload platform
      // evidence, the Cloudflare evidence for
      // Cloudflare's tenant suffixes, or the email lane
      // for a platform with a published abuse address
      // (Netlify, v1.0.97 — the Gmail build's RC11).
      // The host leg below stands down for platform
      // rows (the lib builds no host lane for them).
      if (pd.platform && !dressingHit) {
        var plat = pd.platform;
        wrap.appendChild(h("b",
          { "class": "sf-leg-heading" }, "Platform"));
        // v1.0.98 (Michael's live test, Dec 21 2026): the
        // platform row is heading + his one line + button.
        // The role subline ("Linked in this message")
        // stacked over a blue box carrying the line read
        // as three lines saying one thing — "a lot of
        // white space... that just doesn't seem
        // efficient." No role line on a platform row
        // (none renders anywhere now), and the line
        // renders as plain text, not an sf-note box.
        // The wording is his, unchanged.
        wrap.appendChild(h("p",
          { "class": "sf-platform-line" },
          "This is a " + plat.name + " subdomain. " +
          "Report to " + plat.name + "."));
        var platCfDomain = plat.lane === "cloudflare"
          ? claimCloudflareDomain(pd.domain) : null;
        if (plat.lane === "cloudflare" && platCfDomain) {
          var pcfEvidence = SA.buildPayloadCloudflareEvidence
            ? (SA.buildPayloadCloudflareEvidence(a, pd) || "")
            : "";
          var pcfBtnLabel = h("span",
            { "class": "sf-btn-label" },
            cloudflareBtnLabel(platCfDomain));
          var pcfBtn = h("button", { "class": "sf-btn-blue",
            "type": "button" }, pcfBtnLabel);
          payloadCfCopyOpen(pcfBtn, pcfBtnLabel, pcfEvidence, pd);
          wrap.appendChild(
            h("div", { "class": "sf-actions" }, pcfBtn));
        } else if (plat.lane && HYPER_FORM_HINTS[plat.lane]) {
          var pHint = HYPER_FORM_HINTS[plat.lane];
          // v1.0.99 respin (Michael, Dec 25 2026 late
          // live test): the note, the evidence-preview
          // box and the form link that stood above
          // this button are deleted \u2014 the button
          // says it, and the guide on the form carries
          // the text. pTa stays unrendered as the
          // button's copy source, the other kits'
          // shape. (The "Platform" heading and his one
          // line above stay: his Dec 21 ruling.)
          var pTa = h("textarea",
            { id: "sf-payload-platform-evidence-" + key });
          pTa.readOnly = true;
          pTa.value = pd.platformFormEvidence || "";
          var pBtnLabel = h("span",
            { "class": "sf-btn-label" },
            "Copy evidence & open the " + pHint.label +
            " abuse form \u2014 " + pd.domain);
          var pBtn = h("button", { "class": "sf-btn-blue",
            "type": "button" }, pBtnLabel);
          // v1.0.96 (RC01): an AWS platform door stashes
          // the AWS guide payload, like the mail kit —
          // without it the form guide found no case.
          payloadCopyOpen(pBtn, pBtnLabel, pTa, pHint.url,
            pHint === HYPER_FORM_HINTS.aws
              ? payloadAwsGuideExtra(pd) : null,
            { urls: pd.url ? [pd.url] : null });
          wrap.appendChild(
            h("div", { "class": "sf-actions" }, pBtn));
        } else if (plat.abuseEmail && pd.platformComplaint) {
          // v1.0.97 (the Gmail build's 1.0.90 RC11): a
          // platform with a published abuse address
          // (Netlify \u2014 fraud@netlify.com) gets a
          // normal email lane here \u2014 the usual email
          // block \u2014 in place of the "no form kit"
          // note that stood here. A platform with
          // neither a form lane nor an abuse address
          // renders nothing past the one line above:
          // there is nothing to act on.
          wrap.appendChild(payloadEmailBlock(
            pd.platformComplaint,
            pd.domain + "|platform", plat.name));
        }
      }
      // --- the registrar leg ---
      var ri = pd.registrarInfo;
      if (ri && (ri.registrar || ri.registered ||
                 ri.registrarAbuse) && !dressingHit) {
        // v1.0.98 heading purge (Michael's ruling, Dec
        // 21 2026, walking Gmail RC09): the standalone
        // "Registrar" sub-label is DELETED — "We could
        // probably take the word registrar out and put
        // it on the accordion that says report details,
        // click for details and just reword that to
        // registrar click for details." The leg's kit
        // material (note, evidence box, form link)
        // rides in that fold, as the Gmail build's leg
        // already had it; the buttons stay on the face.
        if (ri.freshness && ri.freshness.fresh) {
          var phrase = ri.freshness.daysBefore === 0
            ? "the same day this email arrived"
            : (ri.freshness.daysBefore === 1
              ? "1 day before this email arrived"
              : ri.freshness.daysBefore +
                " days before this email arrived");
          wrap.appendChild(h("p", { "class": "sf-warn" },
            "\u26A0 Registered " + phrase + " \u2014 a classic " +
            "fresh-domain fraud tell."));
        }
        if (pd.registrarFormLane) {
          var lane = pd.registrarFormLane;
          var rKit = [h("p", { "class": "sf-note" },
            "This registrar takes abuse reports only " +
            "through its own form. The box holds the " +
            "report for " + pd.domain + " \u2014 the button " +
            "copies it and opens the form; paste it in " +
            "and submit the form yourself.")];
          var rta = h("textarea",
            { id: "sf-payload-reg-evidence-" + key });
          rta.readOnly = true;
          rta.value = pd.registrarShortEvidence ||
            pd.registrarFormEvidence || "";
          rKit.push(rta);
          rKit.push(h("p", { "class": "sf-fine" },
            "Abuse form: ",
            h("a", { href: lane.url, target: "_blank",
              rel: "noopener" }, lane.linkText)));
          // v1.0.98 (Michael's ruling, Dec 21 2026, walking
          // Gmail RC10): the "Registrar — click for
          // details" fold is DELETED — he could not tell
          // what it referred to, and the guide on the form
          // holds the information. The kit material
          // (note, evidence box, form link) no longer
          // renders; rta stays as the button's copy source
          // (payloadCopyOpen copies its value, with a
          // temporary-box fallback).
          var rBtnLabel = h("span", { "class": "sf-btn-label" },
            "Copy evidence & open the " + lane.label +
            " abuse form");
          var rBtn = h("button", { "class": "sf-btn-blue",
            "type": "button" }, rBtnLabel);
          // 1.0.94: the Porkbun lane's button goes
          // through payloadCdCopyOpen — the copy plus
          // the CleanDNS guide's stash, on the
          // Cloudflare leg's pattern (see its comment).
          // Every other registrar form lane keeps the
          // shared copy-and-open exactly as before:
          // their forms carry no guide to feed. The
          // guide's payload is precomputed HERE, at
          // render time — the only scope on this path
          // where SA is declared (the original extension's
          // RC06 lesson). The values and fallbacks:
          // the row's URL first for the Offending URL
          // box, the row's registrar evidence (short,
          // then full) for the Description, then the
          // message's brand / headers / body / day
          // slices. No reporter email, ever.
          if (lane.kit === "porkbun") {
            var cdPayload = {
              url: pd.url ||
                (SA.buildFormFieldEvidence
                  ? SA.buildFormFieldEvidence(a,
                      "payloadUrl") || ""
                  : ""),
              description: pd.registrarShortEvidence ||
                pd.registrarFormEvidence ||
                (SA.buildFormFieldEvidence
                  ? SA.buildFormFieldEvidence(a,
                      "registrarDescription") || ""
                  : ""),
              brand: SA.buildFormFieldEvidence
                ? SA.buildFormFieldEvidence(a, "brand") ||
                  ""
                : "",
              headers: SA.buildFormFieldEvidence
                ? SA.buildFormFieldEvidence(a, "logs") ||
                  ""
                : "",
              body: SA.buildFormFieldEvidence
                ? SA.buildFormFieldEvidence(a, "body") ||
                  ""
                : "",
              date: SA.buildFormFieldEvidence
                ? SA.buildFormFieldEvidence(a, "date") ||
                  ""
                : "",
              // The full original message rides too,
              // for the guide's evidence attach — the
              // same capped value the Registrar kit's
              // door stashes (cdOriginalText, in
              // renderResult's scope), null when absent
              // or oversized.
              original: cdOriginalText(a)
            };
            payloadCdCopyOpen(rBtn, rBtnLabel, rta,
              cdPayload, lane);
          } else {
            // v1.0.96 (RC01): the guide-backed registrar
            // kits stash their guide payloads from this
            // door too — the sender Registrar kit has
            // stashed them since v1.0.78 (GoDaddy) /
            // v1.0.82 (the nameabuse kits), but the
            // payload row's button is a separate door
            // and never did, so a form opened from a
            // payload row left its guide with no case.
            // The payloads are the sender kit's shapes,
            // with the row's own domain as the reported
            // domain. Kits with no guide (newfold, enom,
            // alibaba, julyname) keep the plain
            // copy-and-open, exactly as before.
            var rGuideExtra = null;
            if (lane.kit === "godaddy") {
              // v1.0.96 (RC02): the payload carries the
              // lane's own reported URL (this row's URL —
              // the one address the form's URL box takes
              // now) and the row's own registrar evidence
              // as the description base. RC01 stashed the
              // sender-frame registrarDescription here,
              // which is the wrong frame for a payload row
              // and came back empty whenever the sender
              // had no form lane of its own — the live
              // test's empty Description box. The guide
              // appends the message's full link list to
              // the description itself (see godaddyPlan).
              rGuideExtra = { godaddy: {
                brand: SA.buildFormFieldEvidence
                  ? SA.buildFormFieldEvidence(a, "brand") || ""
                  : "",
                domain: pd.domain || "",
                url: pd.url || "",
                description: pd.registrarShortEvidence ||
                  pd.registrarFormEvidence ||
                  (SA.buildFormFieldEvidence
                    ? SA.buildFormFieldEvidence(a,
                        "registrarDescription") || ""
                    : "")
              } };
            } else if (lane.kit === "brandfocus" ||
                       lane.kit === "wanshang") {
              // v1.0.98 guide-content audit (Dec 21
              // 2026): the description is THIS row's
              // registrar evidence, mirroring the
              // GoDaddy branch's RC02 repair above —
              // the sender-frame registrarDescription
              // centered the sender domain's registrar
              // case on a payload row's form.
              rGuideExtra = { nameabuse: {
                kit: lane.kit,
                label: lane.label,
                domain: pd.domain || "",
                description: pd.registrarShortEvidence ||
                  pd.registrarFormEvidence ||
                  (SA.buildFormFieldEvidence
                    ? SA.buildFormFieldEvidence(a,
                        "registrarDescription") || ""
                    : "")
              } };
            }
            payloadCopyOpen(rBtn, rBtnLabel, rta, lane.url,
              rGuideExtra,
              { urls: pd.url ? [pd.url] : null });
          }
          wrap.appendChild(
            h("div", { "class": "sf-actions" }, rBtn));
          if (lane.emailStays && pd.registrarComplaint) {
            wrap.appendChild(payloadEmailBlock(
              pd.registrarComplaint,
              pd.domain + "|registrar",
              lane.label || ri.registrar || "the registrar"));
          }
        } else if (pd.registrarComplaint) {
          wrap.appendChild(payloadEmailBlock(
            pd.registrarComplaint,
            pd.domain + "|registrar",
            ri.registrar || "the registrar"));
        } else {
          // Panel-diet: dead-end explanation moves to
          // Blocked lanes, off the face.
          addBlockedNote(h("p", { "class": "sf-note" },
            h("b", null, pd.domain),
            " \u2014 The registrar publishes no abuse " +
            "contact \u2014 no registrar complaint " +
            "could be prepared for this domain."));
        }
      }
      // v1.0.95: the false-WHOIS leg — when this row's
      // registration data is published AND demonstrably
      // false, the ICANN RDDS Inaccuracy leg stands
      // under the registrar leg. Bystander and furniture
      // rows never reach it (their registrar legs closed
      // in the trace); shielded records produce no
      // findings by construction.
      if (pd.registrarInfo && pd.registrarInfo.registrant &&
          SA.whoisInaccuracyFindings && !dressingHit) {
        var pdFindings = SA.whoisInaccuracyFindings(
          pd.registrarInfo, pd.registrantEmailMx);
        if (pdFindings.length) {
          wrap.appendChild(whoisLegEl(pd.domain,
            pd.registrarInfo, pdFindings,
            pd.domain + "|whois"));
        }
      }
      // --- the host leg ---
      // v1.0.96 (RC01): the whole leg stands down on a
      // brand-tracker row (see the stand-down note
      // above); the guard wraps the leg without
      // reindenting it. v1.0.96 (RC02): the guard is
      // the dressing rule now — tracker, wrapper and
      // platform rows all stand the leg down.
      // v1.0.98 (Michael's live test, Dec 21 2026): the
      // guard never actually covered PLATFORM rows.
      // The lib stood their host lane down in the trace
      // (RC11 — no host complaint, no host form
      // evidence built; the facts stay on the row), but
      // this leg rendered anyway: on his Netlify
      // specimen the retained facts carried the AWS
      // form lane, so the panel put up a whole Host row
      // — facts, explainer box, an empty evidence box
      // (hta.value was the never-built hostFormEvidence)
      // and an Amazon AWS form button — under a row
      // whose one lane is the platform desk above. "A
      // lot of white space where maybe a report was
      // supposed to be." The leg now stands down for
      // platform rows exactly as the trace does; the
      // Gmail build's pd.platform branch is the shape
      // this matches (its host leg renders facts only,
      // no form kit — the empty evidence box was
      // Thunderbird-only).
      if (!dressingHit && !pd.platform) {
      // The Website IP / Host / Owned by fact rows are
      // off the panel face (Michael's ruling, Dec 21
      // 2026, walking the RC08 panel: "We've got a
      // website IP another host. Who it's owned by
      // shit that nobody gives a shit about"). The
      // facts live in the evidence/complaint and in
      // the leg's collapsed details fold.
      // v1.0.98 heading purge (his ruling later Dec 21
      // 2026, walking Gmail RC09): the standalone
      // "Host" line is DELETED too — "just have the
      // accordion labeled host. Click for details."
      // The fold carries the leg word now, and the
      // form kit's material (note, evidence box, form
      // link) rides in it with the facts, as the Gmail
      // build's leg already had it; the button stays
      // on the face.
      // v1.0.98 (Michael's ruling, Dec 21 2026, walking
      // Gmail RC10): the "Host — click for details" fold
      // is DELETED — "that whole accordion host click
      // for details it can just go away because the copy
      // evidence and open OVH Cloud abuse form the guide
      // is going to have that information." He had read
      // the fold as belonging to the green button above
      // it. The fact rows and kit material no longer
      // render; the evidence textarea stays as the
      // button's copy source. appendHostFold is kept as
      // a no-op so the leg's shapes below read as they
      // did, minus the fold.
      function appendHostFold(info, kitNodes) {}
      // v1.0.96: a platform row whose host lane is the
      // SAME desk the platform block above just surfaced
      // (the host trace's form lane equals the platform's
      // lane, or the host hides behind the same
      // Cloudflare) does not render that lane twice — the
      // facts stand, with the one-desk note, and the form
      // kit above is the report. Any other host lane on a
      // platform row renders exactly as it did before.
      var hostLaneDup = !!(pd.platform && pd.platform.lane &&
        ((pd.platform.lane === "cloudflare" &&
          pd.hostCloudflare) ||
         (pd.hostInfo && pd.hostInfo.formLane &&
          pd.hostInfo.formLane === pd.platform.lane)));
      if (hostLaneDup) {
        appendHostFold(pd.hostInfo);
        addBlockedNote(h("p", { "class": "sf-note" },
          h("b", null, pd.domain),
          " \u2014 host is the same desk as the " +
          "platform report; one desk, one report"));
      } else if (pd.hostCloudflare &&
          claimCloudflareDomain(pd.domain)) {
        // v1.0.96 (RC04): no note here — the "Cloudflare
        // hides the real host" line floated between the
        // lane above's button and this lane's button, so
        // its owner was ambiguous; the owner called it
        // unnecessary. The button below is the lane.
        var cfEvidence = SA.buildPayloadCloudflareEvidence
          ? (SA.buildPayloadCloudflareEvidence(a, pd) || "")
          : "";
        var cBtnLabel = h("span", { "class": "sf-btn-label" },
          cloudflareBtnLabel(pd.domain));
        var cBtn = h("button", { "class": "sf-btn-blue",
          "type": "button" }, cBtnLabel);
        payloadCfCopyOpen(cBtn, cBtnLabel, cfEvidence, pd);
        wrap.appendChild(
          h("div", { "class": "sf-actions" }, cBtn));
      } else if (pd.hostHidden) {
        addBlockedNote(h("p", { "class": "sf-note" },
          h("b", null, pd.domain),
          " \u2014 " +
          window.SpamAvenger.HOST_HIDDEN_EXPLANATION));
      } else if (pd.hostIsMailDesk) {
        addBlockedNote(h("p", { "class": "sf-note" },
          h("b", null, pd.domain),
          " \u2014 hosted on the same network, with " +
          "the same abuse desk, as the mail host " +
          "complaint; one desk, one complaint, no " +
          "second one prepared"));
      } else if (pd.hostInfo && pd.hostInfo.ip) {
        var hi = pd.hostInfo;
        var hint = hi.formLane === "ovh" ? OVH_FORM_HINT
          : (hi.formLane ? HYPER_FORM_HINTS[hi.formLane] : null);
        // v1.0.98: the form kit renders only with its
        // report text in hand — an evidence box without
        // the evidence is the blank wall above, whatever
        // lane shape produced it.
        // v1.0.99 respin: claim the (form + domain)
        // pair — the link-host section rendered this
        // identical button before the payload trace
        // landed (Michael's httpbin screenshots), so
        // this leg stands down whole on a lost claim.
        if (hi.formLane && hint && pd.hostFormEvidence &&
            claimFormLane(hi.formLane, pd.domain)) {
          var hKit = [h("p", { "class": "sf-note" },
            "This host takes abuse reports only through " +
            "its own form. The box holds the report for " +
            pd.domain + " \u2014 the button copies it and " +
            "opens the " + hint.label + " abuse form; " +
            "paste it in and submit the form yourself.")];
          var hta = h("textarea",
            { id: "sf-payload-host-evidence-" + key });
          hta.readOnly = true;
          hta.value = pd.hostFormEvidence || "";
          hKit.push(hta);
          if (hint.showLink) {
            hKit.push(h("p", { "class": "sf-fine" },
              "Abuse form: ",
              h("a", { href: hint.url, target: "_blank",
                rel: "noopener" }, hint.linkText)));
          }
          appendHostFold(hi, hKit);
          var hBtnLabel = h("span", { "class": "sf-btn-label" },
            "Copy evidence & open the " + hint.label +
            " abuse form \u2014 " + pd.domain);
          var hBtn = h("button", { "class": "sf-btn-blue",
            "type": "button" }, hBtnLabel);
          // v1.0.96 (RC01): an AWS host door stashes the
          // AWS guide payload — this is the door the
          // owner's 1.0.95 live test used (a payload
          // domain hosted on CloudFront): the form
          // opened, the guide found no case.
          payloadCopyOpen(hBtn, hBtnLabel, hta, hint.url,
            hint === HYPER_FORM_HINTS.aws
              ? payloadAwsGuideExtra(pd) : null,
            { urls: pd.url ? [pd.url] : null });
          wrap.appendChild(
            h("div", { "class": "sf-actions" }, hBtn));
        } else if (hi.formLane && hint &&
            pd.hostFormEvidence) {
          // Deduplicated: this form for this domain
          // already stands on the link-host (or
          // website) leg. No second button, no email
          // fallback to the same desk, no repeated
          // heading over an identical action.
        } else if (pd.hostComplaint) {
          appendHostFold(hi);
          wrap.appendChild(payloadEmailBlock(pd.hostComplaint,
            pd.domain + "|host",
            hi.org || "the host"));
        } else {
          appendHostFold(hi);
          addBlockedNote(h("p", { "class": "sf-note" },
            h("b", null, pd.domain),
            " \u2014 The host publishes no abuse " +
            "contact \u2014 no hosting complaint could " +
            "be prepared for this domain."));
        }
      } else if (!sfNetLookupsAllowed) {
        // v1.0.99 panel-clarity-2 (Michael's live test,
        // Dec 25 2026): with lookups OFF this line claimed
        // httpbin.org "does not resolve to a website" —
        // an unchecked assertion dressed as a finding,
        // the SPF/DMARC bug class. Unchecked says
        // unchecked.
        addBlockedNote(h("p", { "class": "sf-note" },
          h("b", null, pd.domain),
          " \u2014 This site wasn't checked \u2014 " +
          "network lookups are off. Enable lookups " +
          "above to check who hosts it."));
      } else {
        addBlockedNote(h("p", { "class": "sf-note" },
          h("b", null, pd.domain),
          " \u2014 This domain does not resolve to a " +
          "website \u2014 there is no host to report."));
      }
      } // end of the host leg (dressing guard)
      // --- the Netcraft leg (RC12) ---
      // Gating mirrors the row's registrar/host lanes:
      // never on furniture-only / covered-by-sender /
      // benign rows (those returned earlier); on
      // bystander rows only when the row carries the
      // message's primary link; and the evidence builder
      // returns nothing without a page URL. RC15: no
      // evidence textarea — the button copies AND stashes
      // the built evidence string. RC16: the button
      // carries the \u2713 + time chip under
      // "<domain>|netcraft".
      // v1.0.96 (RC02): the owner's ruling, verbatim —
      // "Netcraft shouldn't be included in anything
      // unless it's that one specific IPFS type URL."
      // The leg now surfaces ONLY when the gate finds an
      // IPFS route for this row (the 1.0.95 gate's
      // ipfsUrl: in the row's own URLs, its redirect
      // chain, or the probed landing's links — and the
      // submitted URL is that IPFS URL). The pre-RC02
      // legacy fallback (the leg rendering whenever no
      // probe had inspected the landing) and the
      // collapsed "no IPFS route found" note are both
      // gone: a non-IPFS row carries no Netcraft surface
      // at all.
      var ncLead = SA.primaryLink ? SA.primaryLink(a) : null;
      var ncBase = !pd.furnitureOnly && !!pd.url &&
        !(pd.bystander &&
          (pd.urls || []).indexOf(ncLead) === -1);
      if (ncBase) {
        // v1.0.95: the IPFS gate
        // (thunderbird-netcraft-ipfs-gate-queued.md),
        // narrowed by the RC02 ruling above: the verdict
        // still reads the row's own URLs (string work,
        // always available) and the lane-gating probe's
        // landing for the row carrying the primary link
        // (final URL + page text, stashed on a.laneGate
        // by runLaneGating) — but only an ipfsUrl verdict
        // surfaces the leg now. When the IPFS URL is the
        // payload, the submitted evidence carries THAT
        // URL.
        var ncFacts = null;
        if (a.laneGate && ncLead &&
            (pd.urls || []).indexOf(ncLead) !== -1 &&
            (a.laneGate.linkFinalUrl || a.laneGate.linkPageRaw)) {
          ncFacts = {
            finalUrl: a.laneGate.linkFinalUrl || null,
            pageText: a.laneGate.linkPageRaw || null
          };
        }
        var ncVerdict = SA.netcraftGateVerdict
          ? SA.netcraftGateVerdict(a, pd, ncFacts)
          : { ipfsUrl: null, looked: false };
        var ncPd = ncVerdict.ipfsUrl
          ? Object.assign({}, pd, { url: ncVerdict.ipfsUrl })
          : pd;
        var ncEvidence = ncVerdict.ipfsUrl &&
          SA.buildPayloadNetcraftEvidence
          ? SA.buildPayloadNetcraftEvidence(a, ncPd) : null;
        if (ncEvidence) {
          wrap.appendChild(h("b",
            { "class": "sf-leg-heading" }, "Netcraft"));
          wrap.appendChild(h("p", { "class": "sf-note" },
            "Netcraft blocks reported phish in browser " +
            "and antivirus feeds and pursues the takedown " +
            "with the host and registrar."));
          var nBtnLabel = h("span", { "class": "sf-btn-label" },
            "Copy evidence & open the Netcraft report form \u2197");
          var nBtn = h("button", { "class": "sf-btn-blue",
            "type": "button" }, nBtnLabel);
          var ncLaunchKey = (pd.domain || "") + "|netcraft";
          nBtn.addEventListener("click", function () {
            var ncNow = Date.now();
            payloadLaunched[ncLaunchKey] = ncNow;
            saBadgeOnElement(nBtn, "payload", ncNow, false);
            saCopyLabel(nBtnLabel, ncEvidence,
              "Copied! The form is open \u2014 the guide " +
                "there pastes it in for you",
              "The form is open \u2014 the guide there " +
                "pastes the report text in for you");
            stashThenOpen("https://report.netcraft.com/report",
              function () {}, null, {
                description: ncEvidence,
                comments: ncEvidence,
                evidence: ncEvidence,
                // Guide-content audit centering: the
                // IPFS page is the reported thing.
                urls: ncPd.url ? [ncPd.url] : [],
                ip: "",
                server: "",
                netcraft: {
                  evidence: ncEvidence,
                  url: ncPd.url || "",
                  domain: pd.domain || ""
                }
              })({});
          });
          var ncPrior = payloadLaunched[ncLaunchKey];
          if (ncPrior) {
            saBadgeOnElement(nBtn, "payload", ncPrior, false);
          }
          wrap.appendChild(
            h("div", { "class": "sf-actions" }, nBtn));
        }
      }
      // v1.0.99 respin (Michael's Dec 25 21:50 MST
      // live test): the urlscan.io line that stood
      // here at the row's foot — bare service name
      // between the blue buttons, meaning nothing to
      // a regular user — is DELETED from the face.
      // It lives in the collapsed "What all this
      // means" summary now, with the note explaining
      // what urlscan.io is (see refreshSummary).
      return wrap;
    }
    function renderPayloadSection() {
      var SA = window.SpamAvenger;
      var rows = (a.payloadDomains || []).filter(function (pd) {
        if (pd && pd.platform && pd.platform.lane && a.hyperscaler && pd.platform.lane === a.hyperscaler) return false;
        return true;
      });
      if (!SA || !rows.length) return;
      if (stack.querySelector("#sf-sec-payload")) return;
      // v1.0.98 (Michael's ruling, Dec 21 2026, on the
      // flattened build): the blue/green accordion
      // around this section is gone — no frame, no
      // header bar, no expand/collapse. His flatten
      // intent ("just do the payload domains walk and
      // order the buttons green and blue that come out
      // of that") was the accordion itself, not only
      // the walk stage inside it. The payload rows —
      // direct domains and walk destinations alike —
      // render flat on the panel face under a plain
      // heading, buttons in the normal green/blue
      // order, per his standing panel rule (Dec 12):
      // action buttons sit on the face, never inside
      // a fold. Only this section's accordion dies;
      // the other lanes keep theirs.
      var secEl = h("div", { "class": "sf-payload-section",
        "id": "sf-sec-payload" });
      // v1.0.98 heading purge (Michael's ruling, Dec 21
      // 2026, walking Gmail RC09): the "Payload domains
      // — where the links lead" heading is DELETED —
      // "Don't think we need the payload domains where
      // the links lead text." The rows stand on the
      // face without a section heading over them.
      stack.appendChild(secEl);
      var pidToggle = stack.querySelector("#sf-sec-pid-toggle");
      if (pidToggle) {
        stack.insertBefore(secEl, pidToggle);
      }
      regroupLanes();
      var w = h("div", { "class": "sf-complaint" });
      var rowsBox = h("div", null);
      // v1.0.97: the rendered row elements, by domain —
      // the redirect resolver below replaces a stood-down
      // row's element in place when the walk lands.
      // v1.0.98 (the flatten — Michael's ruling, Dec 21
      // 2026): a destination the walk finds is an
      // ordinary payload
      // domain, and its row takes its place in this
      // same sequence — where the redirecting row
      // stood, or right after it when that row still
      // stands — not appended below as the walk's
      // output. rowOrder is the sequence; placeRowEl
      // slots a destination into it and re-appends the
      // elements in order (moving nodes keeps their
      // state and listeners).
      var rowEls = {};
      var rowOrder = [];
      var destParent = {};
      var stoodDownRows = {};
      function placeRowEl(pd, rowEl) {
        rowEls[pd.domain] = rowEl;
        var parent = pd.viaRedirect &&
          pd.viaRedirect.parentDomain;
        var idx = parent ? rowOrder.indexOf(parent) : -1;
        if (idx === -1) {
          rowOrder.push(pd.domain);
        } else {
          var at = idx + (stoodDownRows[parent] ? 0 : 1);
          while (at < rowOrder.length &&
              destParent[rowOrder[at]] === parent) at++;
          rowOrder.splice(at, 0, pd.domain);
          destParent[pd.domain] = parent;
        }
        rowOrder.forEach(function (d) {
          var el = rowEls[d];
          if (el) rowsBox.appendChild(el);
        });
      }
      rows.forEach(function (pd) {
        rowOrder.push(pd.domain);
        // v1.0.96 (RC03): a dressing row returns null —
        // its one line lives in the Blocked lanes group
        // (see payloadRowEl), not in this list.
        var rowEl = payloadRowEl(pd);
        if (rowEl) {
          rowsBox.appendChild(rowEl);
          rowEls[pd.domain] = rowEl;
        }
      });
      w.appendChild(rowsBox);
      // v1.0.99 (ATN rejection of 1.0.98, reviewer John
      // Bieling, Dec 25 2026; Michael's ruling same
      // day): NO automatic walk. A message link can be
      // a one-time download or a 2FA confirmation, so
      // no link is fetched on panel open — each link
      // is listed with its own button, and only the
      // link the user clicks is walked. The lookups
      // opt-in still gates the whole thing.
      var walkRunning = {};
      function runWalk(url, btn, labelEl, statusEl) {
        if (!url || walkRunning[url]) return;
        walkRunning[url] = true;
        if (btn) btn.disabled = true;
        if (labelEl) labelEl.textContent = "Following this link\u2026";
        if (statusEl) statusEl.textContent = "";
        // v1.0.99 respin (Michael's live test, Dec 25
        // 2026): a walk click that found nothing said
        // nothing — tinyurl.com answered 403 (Cloudflare
        // refusing non-browser fetches; no allowed
        // header changes that) and the panel just
        // relabeled the button. Every outcome now
        // reports in plain words under the button.
        function walkDomainOf(u) {
          var host = SA.hostOfUrl ? SA.hostOfUrl(u) : u;
          return (SA.registrableDomain &&
            SA.registrableDomain(host)) || host || u;
        }
        // Panel-diet: a successful walk's benefit
        // sentence leaves the face (the New-tagged
        // destination heading says it); the summary
        // keeps one short factual line. Blocked /
        // no-redirect / failure outcomes still report
        // on the face exactly as before (outcome
        // honesty) — those call reportWalk(text)
        // with no second argument.
        // v1.0.99 respin (WhatsApp specimen): a walk
        // landing on a stood-down platform destination
        // says no complaint was prepared for it, in the
        // same breath as the redirect fact — the outcome
        // line never leaves whatsapp.com standing as
        // the implied report target.
        function stoodDownClause(domain) {
          if (isWhatsAppDomain(domain)) {
            return " No complaint prepared against " +
              "WhatsApp \u2014 see Blocked lanes.";
          }
          try {
            if (SA.isPopularHost &&
                SA.isPopularHost(domain)) {
              return " No complaint prepared against " +
                "it \u2014 see Blocked lanes.";
            }
            if ((SA.dressingForUrls &&
                 SA.dressingForUrls(
                   ["https://" + domain + "/"])) ||
                (SA.isBenignRedirectDomain &&
                 SA.isBenignRedirectDomain(domain))) {
              return " No complaint prepared for it.";
            }
          } catch (e) {}
          return "";
        }
        function reportWalk(text, summaryOnly) {
          summaryState.markArmed = true;
          if (statusEl) {
            statusEl.textContent = summaryOnly ? "" : text;
          }
          summaryState.walked.push(text);
          refreshSummary();
        }
        Promise.all([saBg({ kind: "walk", url: url }, 45000)])
          .then(function (resps) {
          if (sfCurrentMsgKey !== msgKey) return;
          var chains = [];
          var walkResp = (resps || [])[0] || null;
          (resps || []).forEach(function (r) {
            if (r && Array.isArray(r.chain) &&
                r.chain.length > 1) {
              chains.push(r);
            }
          });
          // v1.0.97 (ported from the Gmail build's 1.0.90
          // release): the redirect resolver. A chain that
          // ends on a different domain than it started
          // proves its payload row only redirects — the
          // row's lanes come down (the lib's
          // applyRedirectStandDown) and its element is
          // replaced by the fold (the payloadRowEl call
          // below lands the Blocked note and returns
          // null). The destination's lanes are the ones
          // collectRedirectDomains + traceRedirectDomains
          // stand up from the same chains, and since the
          // v1.0.98 flatten its row slots into the
          // payload sequence where the redirector stood
          // (placeRowEl) instead of arriving below as
          // the walk's output. Rows the walk could not
          // resolve — dead end, block, timeout, or a
          // chain that stays on its own domain — keep
          // their lanes exactly as rendered. No domain
          // list gates any of this: the resolution is
          // the test.
          var standDowns = SA.redirectStandDowns
            ? SA.redirectStandDowns(a, chains) : [];
          standDowns.forEach(function (sd) {
            (a.payloadDomains || []).forEach(function (pd) {
              if (pd.domain !== sd.domain || pd.redirectsTo) {
                return;
              }
              if (pd.coveredBySender || pd.furnitureOnly ||
                  pd.benign || pd.bystander) return;
              SA.applyRedirectStandDown(pd, sd);
              stoodDownRows[pd.domain] = true;
              var oldEl = rowEls[pd.domain];
              if (oldEl) {
                payloadRowEl(pd);
                if (oldEl.parentNode) {
                  oldEl.parentNode.removeChild(oldEl);
                }
                delete rowEls[pd.domain];
              }
              // v1.0.98 sort ruling: the row's legs were
              // lifted into the stack as regroup units;
              // the stand-down takes them down with the
              // row, or the redirector's buttons would
              // stand after its lanes stood down.
              Array.prototype.forEach.call(
                stack.querySelectorAll(".sf-lane-leg"),
                function (leg) {
                  if (leg.getAttribute("data-domain") ===
                      pd.domain && leg.parentNode) {
                    leg.parentNode.removeChild(leg);
                  }
                });
            });
          });
          var found = SA.collectRedirectDomains
            ? SA.collectRedirectDomains(a, chains) : [];
          if (!found.length) {
            walkRunning[url] = false;
            if (btn) btn.disabled = false;
            if (labelEl) {
              labelEl.textContent = perLinkBtnText(url, true);
            }
            var dom = walkDomainOf(url);
            // v1.0.99 respin (Michael's httpbin test,
            // Dec 25 2026): the walk DID reach
            // example.com, but that domain already had
            // a payload row (nested extraction), so
            // collectRedirectDomains found nothing new
            // and this mapping fell through to "stays
            // on httpbin.org" — false. The outcome now
            // reads the chain's actual landing domain:
            // "stays on" only for a completed walk
            // observed landing on the same domain, and
            // an errored/truncated/inconclusive walk
            // never claims no redirect.
            var wChain = (walkResp &&
              Array.isArray(walkResp.chain))
              ? walkResp.chain : [];
            var finalDom = wChain.length
              ? walkDomainOf(wChain[wChain.length - 1])
              : null;
            var landedElsewhere = !!(finalDom &&
              finalDom !== dom && wChain.length > 1);
            if (walkResp && walkResp.error) {
              reportWalk(landedElsewhere
                ? "This link redirects to " + finalDom +
                  ", but the check couldn't complete " +
                  "past there. Nothing changed."
                : "The check couldn't complete " +
                  "\u2014 " + dom + " didn't answer. " +
                  "Nothing changed.");
            } else if (walkResp && walkResp.status >= 400) {
              // v1.0.99 respin (jargon sweep, Michael's
            // Dec 25 21:50 MST live test): no raw
            // status code on the face — "(HTTP 403)"
            // told a regular user nothing the plain
            // words don't.
            reportWalk(landedElsewhere
                ? "This link redirects to " + finalDom +
                  ", which refused the check. The lanes " +
                  "above stand as they are."
                : dom + " refused the check, so the " +
                  "real destination couldn't be found. " +
                  "The lanes above stand as they are.");
            } else if (landedElsewhere) {
              reportWalk(dom + " redirects to " +
                finalDom + "." + stoodDownClause(finalDom),
                true);
            } else if (walkResp && !walkResp.truncated &&
                walkResp.status > 0 &&
                walkResp.status < 400 &&
                wChain.length > 1 && finalDom === dom) {
              reportWalk("This link stays on " + dom +
                " \u2014 no redirect to another site.");
            } else if (walkResp && !walkResp.truncated &&
                walkResp.status > 0 &&
                walkResp.status < 400 &&
                wChain.length === 1) {
              reportWalk("This link goes straight to " +
                dom + " \u2014 no redirect to follow.");
            } else {
              reportWalk("The check couldn't complete " +
                "\u2014 where this link lands couldn't " +
                "be observed. Nothing changed.");
            }
            regroupLanes();
            return null;
          }
          return SA.traceRedirectDomains(a, found)
            .then(function (newRows) {
              if (sfCurrentMsgKey !== msgKey) return;
              (newRows || []).forEach(function (pd) {
                // RC03: same null contract as the
                // initial render — a dressing row found
                // by the walk folds into Blocked lanes.
                // A real row slots into the payload
                // sequence at its redirector's place
                // (the flatten).
                // v1.0.99 panel-clarity-2: what the walk
                // creates is marked New (heading tag,
                // repeated on split legs) so the delta
                // is visible at a glance.
                pd.__saNew = true;
                var rowEl = payloadRowEl(pd);
                if (rowEl) placeRowEl(pd, rowEl);
              });
              walkRunning[url] = false;
              if (btn) btn.disabled = false;
              if (labelEl) {
                labelEl.textContent = perLinkBtnText(url, true);
              }
              // Panel-diet: success benefit sentence
              // deleted from the face; summary keeps
              // the short factual line. An errored
              // walk still reports on the face.
              var srcDom = walkDomainOf(url);
              if (walkResp && walkResp.error) {
                reportWalk("This link redirects to " +
                  found[0].domain + ", but the check " +
                  "couldn't complete past there.");
              } else {
                reportWalk(srcDom + " redirects to " +
                  found[0].domain + "." +
                  stoodDownClause(found[0].domain), true);
              }
              regroupLanes();
              // Bring the new destination section into
              // view — it can land far from the walk
              // button after color sorting.
              try {
                var newHead = stack.querySelector(
                  ".sf-domain-heading .sf-new-tag");
                if (newHead && newHead.parentNode &&
                    newHead.parentNode.scrollIntoView) {
                  newHead.parentNode.scrollIntoView(
                    { block: "nearest" });
                }
              } catch (e) {}
            });
        }).catch(function () {
          walkRunning[url] = false;
          if (btn) btn.disabled = false;
          if (labelEl) {
            labelEl.textContent = perLinkBtnText(url, false);
          }
          reportWalk("The check couldn't complete " +
            "\u2014 nothing changed.");
          regroupLanes();
        });
      }
      // Per-link walk controls, on the face. Rendered
      // only with the lookups opt-in on; rendering
      // fetches nothing.
      function perLinkBtnText(url, done) {
        var host = SA.hostOfUrl ? SA.hostOfUrl(url) : url;
        var dom = (SA.registrableDomain &&
          SA.registrableDomain(host)) || host || url;
        return (done ? "Follow this link again \u2014 "
                     : "Follow this link's redirects \u2014 ") + dom;
      }
      if (sfNetLookupsAllowed) {
        // Candidate links are the actionable payload
        // rows' own links — dressing, furniture,
        // benign, covered and bystander rows are not
        // listed (their domains stay off the panel
        // face, as before).
        var walkUrls = [];
        rows.forEach(function (pd) {
          if (!pd || pd.coveredBySender || pd.furnitureOnly ||
              pd.benign || pd.bystander || pd.redirectsTo) return;
          var pdUrls = (pd.urls && pd.urls.length)
            ? pd.urls : (pd.url ? [pd.url] : []);
          if (SA.dressingForUrls && SA.dressingForUrls(pdUrls)) {
            return;
          }
          pdUrls.forEach(function (u) {
            u = String(u || "")
              .replace(/&amp;/gi, "&")
              .replace(/&#0*38;/g, "&")
              .replace(/&#x0*26;/gi, "&");
            if (/^https?:\/\//i.test(u) &&
                walkUrls.indexOf(u) === -1) walkUrls.push(u);
          });
        });
        // v1.0.99 respin (Michael's tinyurl test, Dec 25
        // 2026): the same domain rendered two walk
        // buttons — the specific short link and a bare
        // http://tinyurl.com root. When a domain has a
        // specific-path URL in the list, drop its
        // bare-root URLs (path empty or "/"). Distinct
        // specific paths on one domain each keep their
        // button; a bare root alone still lists.
        (function () {
          function walkDomain(u) {
            var host = SA.hostOfUrl ? SA.hostOfUrl(u) : u;
            return ((SA.registrableDomain &&
              SA.registrableDomain(host)) || host || "")
              .toLowerCase();
          }
          function isBareRoot(u) {
            var m = /^https?:\/\/[^/?#]+(\/[^?#]*)?(\?[^#]*)?/i
              .exec(u);
            if (!m) return false;
            var path = m[1] || "";
            return (path === "" || path === "/") && !m[2];
          }
          var specificDomains = {};
          walkUrls.forEach(function (u) {
            if (!isBareRoot(u)) {
              specificDomains[walkDomain(u)] = true;
            }
          });
          // v1.0.99 respin (httpbin test): a URL nested
          // inside another listed URL's query (or a
          // bare root whose domain is that nested
          // cargo) is not a link of its own — no walk
          // button for it.
          walkUrls = walkUrls.filter(function (u) {
            return !walkUrls.some(function (v) {
              if (v === u) return false;
              var cut = v.search(/[?#]/);
              if (cut === -1) return false;
              var tail = v.slice(cut);
              if (tail.indexOf(u) !== -1) return true;
              return isBareRoot(u) &&
                tail.indexOf("://" + walkDomain(u)) !== -1;
            });
          });
          walkUrls = walkUrls.filter(function (u) {
            return !(isBareRoot(u) &&
              specificDomains[walkDomain(u)]);
          }).slice(0, 10);
        })();
        if (walkUrls.length) {
          var walkBox = h("div",
            { "class": "sf-link-walk", "id": "sf-link-walk" });
          // Panel-diet (Michael, Dec 25 2026 22:41
          // MST): the one-time warning line and the
          // grayed link text over each button are
          // DELETED from the face. The button is the
          // permission act — nothing is followed
          // until its own button is clicked — and the
          // one-time/2FA substance lives in the
          // collapsed Button colors guide at the top,
          // readable there. The walk still follows
          // the full URL (data-walk-url).
          walkUrls.forEach(function (u) {
            var wLabel = h("span", { "class": "sf-btn-label" },
              perLinkBtnText(u, false));
            var wBtn = h("button", {
              "class": "sf-btn-walk sf-walk-btn",
              "type": "button", "data-walk-url": u }, wLabel);
            var wStatus = h("p",
              { "class": "sf-note sf-walk-status" }, "");
            wBtn.addEventListener("click", function () {
              runWalk(u, wBtn, wLabel, wStatus);
            });
            walkBox.appendChild(
              h("div", { "class": "sf-actions" }, wBtn));
            walkBox.appendChild(wStatus);
          });
          w.appendChild(walkBox);
        }
      }
      secEl.appendChild(w);
      regroupLanes();
    }
    // v1.0.72: lane gating — the live-website checks and
    // real-host discovery that decide which lanes this panel
    // may honestly offer. Runs after the domain trace (it
    // reads the website IP the trace resolved), mutates the
    // analysis (website suppression / origin replacement /
    // link host assembly), and records its verdicts on
    // a.laneGate for applyClassification. Every failure mode
    // resolves to "unknown" verdicts and an untouched
    // analysis — the panel then behaves exactly as before.
    function runLaneGating() {
      var SA = window.SpamAvenger;
      var gate = { senderSite: null, senderSiteRg: null,
        senderDnsRg: null, linkSite: null, linkDomain: null };
      a.laneGate = gate;
      // ATN fix: with network lookups OFF, gating returns
      // the null gate immediately — no probeSite/background
      // probe calls fire, and the verdicts stay null (the
      // existing no-data paths treat that as "unknown").
      // With the opt-in ON, the probe runs under it, which
      // is what the website-check receipt (RC17) keys on.
      if (!sfNetLookupsAllowed) return Promise.resolve(gate);
      a.hostAccess = true;
      if (!SA || !SA.classifySiteProbe) {
        return Promise.resolve(gate);
      }
      var probeCache = {};
      function probe(host) {
        if (!host) return Promise.resolve(null);
        if (!probeCache[host]) {
          probeCache[host] = saProbeSiteHost(host)
            .then(function (p) {
              if (p && p.outcome === "response") return p;
              // The apex often redirects or answers only on
              // www (or the reverse) — try the other spelling
              // before believing a network failure.
              if (host.indexOf("www.") !== 0) {
                return saProbeSiteHost("www." + host)
                  .then(function (p2) {
                    return (p2 && p2.outcome === "response")
                      ? p2 : p;
                  });
              }
              return p;
            });
        }
        return probeCache[host];
      }
      function verdict(domain, knownIp, probeP, dnsSink) {
        if (!domain) return Promise.resolve("unknown");
        var dnsP = SA.domainNoWebsite
          ? SA.domainNoWebsite(domain) : Promise.resolve(null);
        return Promise.all([probeP, dnsP]).then(function (rs) {
          // 1.0.94 (RC03 port): the raw DNS answer rides
          // out through the sink when the caller passes
          // one — the spoof suppression's liveness
          // fallback reads it (gate.senderDnsRg). The
          // classification below is unchanged.
          if (dnsSink) {
            dnsSink.dnsEmpty = rs[1] === true ? true
              : (rs[1] === false ? false : null);
          }
          return SA.classifySiteProbe({
            dnsEmpty: rs[1] === true ? true
              : (rs[1] === false ? false : null),
            frontDoor: knownIp ? SA.isFrontDoorIp(knownIp)
              : false,
            probe: rs[0]
          });
        }).catch(function () { return "unknown"; });
      }
      var senderDomain = String(a.senderDomain || "")
        .toLowerCase();
      // Public 1.0.72 release (internal build .73): the
      // REGISTRABLE domain of the From address — the domain
      // the registrar lane complains about and the trigger's
      // MX leg grades. Leg (2) of the spoof suppression
      // (liveness) reads a verdict for THIS domain
      // (gate.senderSiteRg below), not the From host's: a
      // spoofed subdomain has no website of its own, so
      // grading the host let support@verify.colorami.com
      // escape suppression on Nov 8 2026 while the
      // registrar lane aimed a full complaint at
      // colorami.com's registrar. The website lane's own
      // gates keep grading the From host exactly as before;
      // only the suppression trigger's liveness leg moves.
      var senderDomainRg = (SA.registrableDomain
        ? SA.registrableDomain(senderDomain) : "") ||
        senderDomain;
      var linkDomain = SA.primaryLinkDomain
        ? SA.primaryLinkDomain(a) : null;
      var linkHostName = null;
      if (SA.primaryLink && SA.hostOfUrl) {
        linkHostName = SA.hostOfUrl(SA.primaryLink(a) || "") ||
          null;
      }
      gate.linkDomain = linkDomain;
      var senderProbeP = (senderDomain && !a.skipComplaint)
        ? probe(senderDomain) : Promise.resolve(null);
      var senderRgProbeP = (senderDomainRg &&
          senderDomainRg !== senderDomain && !a.skipComplaint)
        ? probe(senderDomainRg) : senderProbeP;
      var linkProbeP = linkHostName ? probe(linkHostName)
        : Promise.resolve(null);
      var linkInfoP = Promise.resolve(null);
      if (linkHostName && SA.websiteHostFor) {
        linkInfoP = SA.websiteHostFor(linkHostName)
          .catch(function () { return null; })
          .then(function (info) {
            if (info || !linkDomain ||
                linkDomain === linkHostName) return info;
            return SA.websiteHostFor(linkDomain)
              .catch(function () { return null; });
          });
      }
      return Promise.all([senderProbeP, linkProbeP, linkInfoP,
          senderRgProbeP])
        .then(function (rs) {
          var linkInfo = rs[2];
          // v1.0.95: two probe by-products ride the gate
          // for the new lanes. The Netcraft IPFS gate
          // reads the LINK probe's landing (final URL +
          // raw page text) — its detection claims only
          // what this probe actually fetched. The
          // spoofed-domain notice reads a contact email
          // published on the SENDER domain's own site,
          // extracted from the probe's raw HTML under
          // the footer rule (mailto: links plus
          // Cloudflare-scrambled data-cfemail values,
          // decoded) — the rg probe stands in when the
          // From host is a subdomain with no site of its
          // own.
          if (rs[1] && rs[1].outcome === "response") {
            gate.linkFinalUrl = rs[1].finalUrl || null;
            gate.linkPageRaw = rs[1].raw || null;
          }
          var senderProbeRes = rs[0] || rs[3];
          gate.senderSiteEmail = saSiteEmailFromHtml(
            senderProbeRes && senderProbeRes.raw,
            senderDomainRg);
          var jobs = [];
          // 1.0.94 (RC03 port): the registrable domain's
          // raw DNS answer, threaded out of the verdict
          // calls for the spoof fallback — true when the
          // domain's DNS carries web records, false when
          // it answered empty, null when DNS itself could
          // not speak.
          var senderDnsSink = {}, senderRgDnsSink = {};
          function recordDnsRg(sink) {
            gate.senderDnsRg = sink.dnsEmpty === false
              ? true
              : (sink.dnsEmpty === true ? false : null);
          }
          jobs.push(verdict(senderDomain,
            a.websiteHost ? a.websiteHost.ip : null,
            Promise.resolve(rs[0]), senderDnsSink)
            .then(function (v) {
              gate.senderSite = v;
              // The From host IS the registrable domain:
              // one verdict serves both scopes.
              if (senderDomainRg === senderDomain) {
                gate.senderSiteRg = v;
                recordDnsRg(senderDnsSink);
              }
            }));
          if (senderDomainRg !== senderDomain) {
            jobs.push(verdict(senderDomainRg, null,
              Promise.resolve(rs[3]), senderRgDnsSink)
              .then(function (v) {
                gate.senderSiteRg = v;
                recordDnsRg(senderRgDnsSink);
              }));
          }
          jobs.push(verdict(linkHostName || linkDomain,
            linkInfo ? linkInfo.ip : null,
            Promise.resolve(rs[1])).then(function (v) {
              gate.linkSite = v;
            }));
          return Promise.all(jobs).then(function () {
            return { linkInfo: linkInfo };
          });
        }).then(function (ctx) {
          // --- the sender's own website ---
          var w = a.websiteHost;
          // Public 1.0.72 release (internal build .73): the
          // spoofed-From suppression (lib fromDomainSpoofed,
          // Michael's Nov 8 2026 call) — a LIVE website on
          // the From domain, a message that did not come from
          // that domain's own mail infrastructure, and no
          // link pointing at the domain itself: the domain
          // belongs to somebody else, likely another victim,
          // so BOTH domain lanes close here and
          // renderDomainTraceSections prints the suppression
          // note where they would have stood. The traced
          // facts stay on the analysis as evidence; the mail
          // lane, link lane and every other lane are
          // untouched. The liveness leg is graded INSIDE the
          // lib on gate.senderSiteRg — the registrable
          // domain's verdict — so a spoofed subdomain whose
          // apex runs a live site fires here even though the
          // From host itself has no website (the Nov 8 2026
          // verify.colorami.com escape).
          // 1.0.94 (RC03 port): the hard rule rides the
          // same branch — a From domain that IS the
          // recipient's own domain suppresses on that
          // fact alone (lib fromOwnDomain), same flag,
          // same nulls, same note. It needs no probe,
          // so it also fires when every verdict came
          // back "unknown". (With lookups OFF this whole
          // chain never runs — but then the trace built
          // no registrar record and no website host
          // either, so there are no sender-domain lanes
          // for the rule to close.)
          if ((SA.fromDomainSpoofed &&
              SA.fromDomainSpoofed(a, gate)) ||
              (SA.fromOwnDomain && SA.fromOwnDomain(a))) {
            a.spoofDomainSuppressed = true;
            a.websiteComplaint = null;
            a.registrarComplaint = null;
            return ctx;
          }
          if (gate.senderSite === "nosite" ||
              gate.senderSite === "parked") {
            // Dead or parked: the website-host complaint lane
            // is suppressed outright — no button, no draft —
            // and renderDomainTraceSections prints Michael's
            // explanation sentence instead.
            a.websiteSuppressed = gate.senderSite;
            a.websiteComplaint = null;
            return ctx;
          }
          if (w && w.ip && SA.isFrontDoorIp(w.ip) &&
              gate.senderSite === "live") {
            // A real site behind a front-door proxy: the
            // complaint must reach the company ACTUALLY
            // hosting it. Discover the origin; found → the
            // lane retargets to that host's abuse desk like
            // any other host; not found → the lane turns off
            // with the hidden-host explanation. The front-door
            // company is never named to the user either way.
            return saDiscoverOrigin(w.domain || senderDomain)
              .then(function (originIp) {
                if (!originIp) {
                  a.websiteHostHidden = true;
                  a.websiteComplaint = null;
                  return ctx;
                }
                return SA.websiteHostForIp(
                  w.domain || senderDomain, originIp)
                  .then(function (info) {
                    if (!info) {
                      a.websiteHostHidden = true;
                      a.websiteComplaint = null;
                      return ctx;
                    }
                    if (a.ip && info.ip === a.ip && info.abuse &&
                        a.abuse &&
                        String(info.abuse).toLowerCase() ===
                          String(a.abuse).toLowerCase()) {
                      info = null; // the mail lane's desk again
                    }
                    a.websiteHost = info;
                    a.websiteComplaint = info
                      ? SA.buildHostingComplaint(a) : null;
                    return ctx;
                  });
              });
          }
          return ctx;
        }).then(function (ctx) {
          // --- the link's host ---
          var info = ctx.linkInfo;
          if (!linkDomain || gate.linkSite !== "live" || !info) {
            return gate;
          }
          function finishLink(li) {
            if (!li) return;
            // Dressing primary link (wa.me & kin): no
            // link-host record, no complaint — the
            // payload row folds with the reason.
            try {
              if (SA.dressingForUrls &&
                  SA.dressingForUrls(
                    [SA.primaryLink(a) || ""])) return;
              if (SA.isPopularHost && SA.hostOfUrl &&
                  SA.isPopularHost(
                    SA.hostOfUrl(SA.primaryLink(a) || ""))) {
                return;
              }
            } catch (e) {}
            if (a.ip && li.ip === a.ip && li.abuse && a.abuse &&
                String(li.abuse).toLowerCase() ===
                  String(a.abuse).toLowerCase()) {
              return; // the mail lane already lands on this desk
            }
            li.url = SA.primaryLink(a);
            a.linkHost = li;
            a.linkComplaint = SA.buildLinkComplaint(a);
          }
          if (SA.isFrontDoorIp(info.ip)) {
            return saDiscoverOrigin(linkDomain)
              .then(function (originIp) {
                if (!originIp) {
                  a.linkHostHidden = true;
                  // v1.0.92: the hidden verdict gets one
                  // more question — is the front door
                  // Cloudflare? Its abuse form forwards
                  // the report to the real host, so a
                  // Cloudflare-fronted link host is not a
                  // dead end: the panel offers that form
                  // (Michael's call, Nov 25 2026 — the
                  // v2.hocnfl.com luxury-bags message,
                  // whose host Spam Avenger could only
                  // call hidden). Best-effort: any failure
                  // leaves the plain hidden verdict
                  // exactly as it was.
                  // v1.0.93: the decision runs through
                  // SA.cloudflareViaFor(info, verdict) —
                  // the address websiteHostFor already
                  // resolved for this host (info.ip) can
                  // settle the question on its own, so a
                  // silent failure of the fresh DNS check
                  // at the end of this long chain can no
                  // longer veto the lane (the RC03 live
                  // miss: hidden note, no lane, on this
                  // very message). The fresh verdict
                  // still speaks first when it answers.
                  var decideCf = function (v) {
                    try {
                      if (SA.dressingForUrls &&
                          SA.dressingForUrls(
                            [SA.primaryLink(a) || ""])) {
                        return gate;
                      }
                      if (SA.isPopularHost && SA.hostOfUrl &&
                          SA.isPopularHost(SA.hostOfUrl(
                            SA.primaryLink(a) || ""))) {
                        return gate;
                      }
                    } catch (e) {}
                    var via = SA.cloudflareViaFor
                      ? SA.cloudflareViaFor(info, v)
                      : (v && v.fronted
                          ? (v.via || "ip") : null);
                    if (via) {
                      a.linkCloudflare = {
                        host: linkHostName || linkDomain,
                        domain: linkDomain,
                        via: via
                      };
                    }
                    return gate;
                  };
                  if (SA.cloudflareFrontedFor) {
                    return SA.cloudflareFrontedFor(
                        linkHostName || linkDomain)
                      .catch(function () { return null; })
                      .then(decideCf);
                  }
                  return decideCf(null);
                }
                return SA.websiteHostForIp(linkDomain, originIp)
                  .then(function (i2) {
                    finishLink(i2);
                    return gate;
                  });
              });
          }
          finishLink(info);
          return gate;
        }).catch(function () { return gate; });
    }

    // v1.0.72: three-way classification drives lane
    // presentation (lib classifyBucket over the header signals
    // plus runLaneGating's site verdicts):
    //   fraud — report lanes lead; the APWG + CISA forward is
    //     offered ONLY in this bucket.
    //   uce — mail-host complaint + FTC lead; no forward.
    //   legit — a real company, merely unwanted: the existing
    //     PID section is promoted to the top of the stack and
    //     opened — it is the primary action for that bucket.
    // Safe Browsing is removed outright when the message's
    // primary link is not a live page (final pass only; an
    // unprobed or unknown link keeps it). Called twice: once
    // on header signals alone (finalPass=false — only the
    // forward row's visibility, which is reversible if gating
    // upgrades the bucket), and again after gating settles
    // (finalPass=true — Safe Browsing removal + PID promotion
    // land here).
    function applyClassification(finalPass) {
      var SA = window.SpamAvenger;
      if (!SA || !SA.classifyBucket) return;
      var bucket = SA.classifyBucket(a, a.laneGate || {});
      a.bucket = bucket;
      if (fwdRow && fwdRow.toggle) {
        var showFwd = bucket === "fraud";
        fwdRow.toggle.style.display = showFwd ? "" : "none";
        if (fwdStatus && fwdStatus.el) {
          fwdStatus.el.style.display = showFwd ? "" : "none";
        }
      }
      if (!finalPass) return;
      if (SA.sbLaneVisible &&
          !SA.sbLaneVisible(a, a.laneGate || {})) {
        if (sbRow && sbRow.toggle) sbRow.toggle.remove();
        if (sbStatus && sbStatus.el) sbStatus.el.remove();
        // Public 1.0.73 release (queued-abuse-note-sb-
        // reference.md): the abuse complaint's blocked note
        // pointed at this lane ("Report the links below via
        // Google Safe Browsing instead") — with the lane
        // itself removed, that pointer dangles. The note's
        // pointer sentence rides in a span marked
        // sf-abuse-sb-fallback at render; remove it here,
        // in the same final pass that removes the lane, so
        // the note stands on the contact fact alone.
        stack.querySelectorAll(".sf-abuse-sb-fallback")
          .forEach(function (el) { el.remove(); });
      }
      if (bucket === "legit") {
        var pidToggle = stack.querySelector("#sf-sec-pid-toggle");
        if (pidToggle) {
          var anyOpen = false;
          var panels = stack.querySelectorAll(".sf-acc-panel");
          for (var i = 0; i < panels.length; i++) {
            if (panels[i].style.display !== "none") {
              anyOpen = true;
              break;
            }
          }
          if (!anyOpen) pidToggle.click();
        }
      }
    }

    // v1.0.83: the domain-trace progress row. The chain
    // below (traceSenderDomain → runLaneGating) routinely
    // takes 10+ seconds — stacked probe timeouts and RDAP
    // round trips — and until now the panel showed NOTHING
    // while it ran: the registrar section popped in late
    // (shoving the panel around mid-read) or never appeared,
    // with no way to tell "still working" from "finished,
    // no lane" (Michael's field report, Nov 24 2026). The
    // row is a placeholder rendered with this render and
    // inserted just above the PID section at the end of it
    // (where placeAbovePid will land the real sections);
    // its text updates as the chain moves from the domain
    // trace to the website checks, and it is removed the
    // moment the chain settles — success OR failure — so
    // the sections take its place, or it vanishes silently
    // on a failed trace, exactly today's no-lane outcome.
    // It belongs to THIS render: every touch is gated on
    // sfCurrentMsgKey === msgKey, so a stale chain can
    // never write into a newer render's panel.
    var traceRow = null, traceRowText = null;
    var traceWanted = !!(window.SpamAvenger.traceSenderDomain &&
      a.senderDomain);
    function setTracePhase(text) {
      if (sfCurrentMsgKey !== msgKey) return; // stale render
      if (traceRowText) traceRowText.textContent = text;
    }
    function finishTraceRow() {
      if (sfCurrentMsgKey !== msgKey) return; // stale render
      if (traceRow && traceRow.parentNode) {
        traceRow.parentNode.removeChild(traceRow);
      }
      traceRow = null;
      traceRowText = null;
    }
    if (traceWanted) {
      traceRowText = h("span", null,
        "Checking the sender\u2019s domain\u2026 website " +
        "and registrar lanes still loading.");
      traceRow = h("div",
        { "class": "sf-trace-row", "id": "sf-trace-row" },
        h("div", { "class": "sf-spin" }), traceRowText);
    }
    var tracePromise = Promise.resolve();
    if (window.SpamAvenger.traceSenderDomain && a.senderDomain) {
      try {
        tracePromise = Promise.resolve(
          window.SpamAvenger.traceSenderDomain(a));
      } catch (e) {
        tracePromise = Promise.resolve();
      }
    }
    var traceChain = tracePromise.then(function () {
      if (sfCurrentMsgKey !== msgKey) return null; // stale render
      setTracePhase("Checking the sender\u2019s website\u2026 " +
        "website and registrar lanes still loading.");
      try { applyClassification(false); } catch (e) {}
      return runLaneGating();
    }).then(function () {
      if (sfCurrentMsgKey !== msgKey) return; // stale render
      finishTraceRow();
      try { renderDomainTraceSections(); } catch (e) {}
      try { addWebsiteCheckDone(); } catch (e) {}
      try { regroupLanes(); } catch (e) {}
      try { applyClassification(true); } catch (e) {}
      // v1.0.95: the payload trace rides the same chain —
      // its section renders when it lands, under the same
      // staleness guard as every async section.
      if (window.SpamAvenger.tracePayloadDomains) {
        try {
          Promise.resolve(
            window.SpamAvenger.tracePayloadDomains(a)
          ).then(function () {
            if (sfCurrentMsgKey !== msgKey) return;
            try { renderPayloadSection(); } catch (e) {}
          }, function () {});
        } catch (e) {}
      }
    }, function () { finishTraceRow(); });
    // Public 1.0.72 release (internal build .73): the Show
    // details gate settles with this chain, on success OR
    // failure — renderDomainTraceSections has appended any
    // website / link detail rows by now, so a waiting toggle
    // opens on the complete fact list.
    traceChain.then(settleDetailsTrace, settleDetailsTrace);
    // v1.0.83: the progress row settles with the chain too,
    // on success OR failure (the handlers above already
    // remove it on the paths they own; this is the belt
    // and braces for any path they miss).
    traceChain.then(finishTraceRow, finishTraceRow);
    // v1.0.38: color-code legend. v1.0.48: built from
    // the show* flags, listing ONLY the colors this
    // render actually uses (green and blue are
    // guaranteed by the FTC / Safe Browsing / Forward
    // section toggles, which always render).
    // v1.0.99 respin (Michael's Dec 25 2026 22:59 MST
    // live test): no "Button colors \u2014 click for
    // details" disclosure at the top any more — the
    // guide is a headed sub-block inside the bottom
    // summary fold, the panel's one click-for-details.
    // Built here, where the color flags settle, and
    // handed to refreshSummary via summaryLegendEl.
    showGreen = true;
    showBlue = true;
    var legendBody = h("p", { "class": "sf-legend" }, "");
    var legendEntries = [];
    if (showGreen) legendEntries.push(["sf-dot-green",
      " green \u2014 an email: one click opens it in Thunderbird, ready to send."]);
    if (showBlue) legendEntries.push(["sf-dot-blue",
      " blue \u2014 a form on a website: the \u2197 means it opens in a new tab."]);
    // v1.0.98 panel cleanup: no mixed-frame or slate
    // headers exist any more — section headings are
    // plain text, so the legend explains only the two
    // button colors.
    legendEntries.forEach(function (e, i) {
      legendBody.appendChild(h("span", { "class": e[0] },
        e[0] === "sf-dot-mixed" ? "" : "\u25CF"));
      legendBody.appendChild(document.createTextNode(
        e[1] + (i < legendEntries.length - 1 ? " " : "")));
    });
    // Panel-diet: the one-time/2FA substance that
    // stood over the walk buttons lives here, in
    // this guide — the per-link button is the
    // permission act, and the reviewer concern stays
    // readable without face clutter. Respin: the
    // guide now sits in the summary fold's Button
    // colors sub-block; the substance moved with it.
    legendBody.appendChild(document.createTextNode(
      " Link checks: no link is followed until you " +
      "click its own button. A one-time download or " +
      "sign-in (2FA) link may be used up by " +
      "following it \u2014 only follow links you " +
      "mean to visit."));
    summaryLegendEl = h("div",
      { "class": "sf-summary-sub", "id": "sf-legend-wrap" },
      h("p", { "class": "sf-summary-subhead" },
        "Button colors"),
      legendBody);
    refreshSummary();
    // A status line under the report buttons confirming, in plain
    // user language, whether the case data was saved for the
    // report form before the form page opens. (v1.0.31–34 this was
    // a diagnostic readout with link counts; v1.0.35 made it
    // user-facing — see the setStashStatus calls below.)
    // v1.0.64: one status line PER report lane: a status written
    // for the FTC lane must land with the FTC lane (directly
    // under its row), not in one shared line under a row of
    // buttons that no longer exists.
    function mkStashStatus(id) {
      var el = h("p", { "class": "sf-fine sf-status", id: id }, "");
      return {
        el: el,
        set: function (msg) { try { el.textContent = msg; } catch (e) {} }
      };
    }
    var ftcStatus = mkStashStatus("sf-ftc-status");
    var sbStatus = mkStashStatus("sf-sb-status");
    // v1.0.30: the report-form links are proper action BUTTONS now.
    // On click: no default navigation — the handler stashes the case
    // details in chrome.storage.local and WAITS for the write to land
    // before opening the form in a new tab, so reportfill.js on the
    // other side can never beat the stash (the v1.0.29 race: the tab
    // opened first and the filler found nothing). The stash never
    // leaves this browser, the filler erases it after use (and
    // ignores it after 30 minutes), and the user still reviews and
    // submits every report themselves. If storage is unavailable the
    // page still opens — a blank form beats a dead button.
    function stashThenOpen(url, setStashStatus, lane, extra) {
      return function (ev) {
        if (ev && ev.preventDefault) ev.preventDefault();
        var opened = false;
        function open() {
          if (opened) return;
          opened = true;
          window.open(url, "_blank", "noopener");
          // v1.0.66: the form tab actually opened — via the
          // storage-success path, the storage-unavailable
          // fallback, or the safety-net timer, this is the one
          // choke point they all pass through — so the lane
          // counts as launched exactly once.
          if (lane) {
            recordLaunched(lane);
            // RC16: for the FTC / Safe Browsing lanes the
            // launched stamp is the on-button chip ONLY —
            // their status line is CLEARED at launch
            // instead of taking the "Launched" text. (The
            // storage-failure warnings below still write
            // after open() and remain the final word.)
            if (lane === "ftc" || lane === "sb") {
              var now0 = Date.now();
              setStashStatus("");
              applyLaunchedBadge(lane, now0);
              return;
            }
            // Public 1.0.72 release (internal build .73),
            // Michael's Nov 8 2026 catch: FTC and Safe
            // Browsing were the only launched lanes whose
            // status line never said so — it stayed on the
            // pre-open "Report ready" text (v1.0.35-era)
            // while Forward ends at "Launched" and the
            // complaint lanes at "Opened", and a return visit
            // already preset these two lanes to "Launched".
            // One shared `now` for the status line and the
            // badge, matching the complaint lanes' pattern.
            var now = Date.now();
            setStashStatus(saLaunchedText(now));
            // v1.0.66-test2: badge the action-row button
            // in-session, at the same choke point.
            applyLaunchedBadge(lane, now);
          }
        }
        try {
          if (typeof chrome === "undefined" || !chrome.storage ||
              !chrome.storage.local) {
            // open() first, warning second: the warning must
            // stay the final word on this lane's status line
            // (open() writes the Launched line, but a form
            // that opened blank is what the user needs to
            // know). Same ordering as the storage-error paths
            // below.
            open();
            setStashStatus("⚠ Couldn't save the report in this " +
              "browser — opening the form blank");
            return;
          }
          // Safety net: if the set callback somehow never fires, the
          // button still opens the page instead of feeling dead. In
          // practice the local write lands in a few ms, long before
          // this fires, so the stash still wins the ordering.
          setTimeout(open, 800);
          var stashData = { pendingReport: {
            // v1.0.98 (Michael's button test, Dec 21
            // 2026): the generic evidence slices the
            // launching lane supplied ride the stash.
            // They were passed in extra for years and
            // dropped here, so the Google guide fell
            // back to a summary and the Alibaba/OVHcloud
            // forms had no case at all.
            description: (extra && extra.description) || null,
            comments: (extra && extra.comments) || null,
            evidence: (extra && extra.evidence) || null,
            headers: (extra && extra.headers) || null,
            urls: (extra && extra.urls && extra.urls.length)
              ? extra.urls.slice(0, 10)
              : (a.urls || []).slice(0, 10),
            from: a.from || "",
            subject: a.subject || "",
            // v1.0.98 guide-content audit (Dec 21 2026):
            // a launching lane may center the stash on
            // its own reported thing — payload doors
            // clear ip/server so no guide consumer can
            // read the SENDER's address as the reported
            // site's (the Gmail build's OVHcloud guide
            // put the sender IP in the form's Location
            // box and OVHcloud flagged "Not an OVHcloud
            // IP"). Absent keys keep the sender frame
            // the message lanes report in.
            ip: (extra && "ip" in extra)
              ? (extra.ip || "") : (a.ip || ""),
            server: (extra && "server" in extra)
              ? (extra.server || "") : (a.host || ""),
            // v1.0.74 (queued-ftc-guided-picks.md): the
            // message's own date rides the stash — the FTC
            // filler's encounter-date fill ("When did you
            // encounter the scam?") answers with the day
            // the reported message arrived, which only the
            // panel knows.
            date: (extra && extra.date) || a.date || "",
            // Public 1.0.72 release (internal build .73):
            // the sextortion flag + demanded wallet ride the
            // stash so reportfill can open the FTC narrative
            // as an extortion report and name the wallet.
            sextortion: !!(a.sextortion && a.sextortion.flagged),
            wallet: (a.sextortion && a.sextortion.wallet) || null,
            // Public 1.0.72 release (internal build .73):
            // the evidence-based spoof verdict (the lib's
            // fromAddressSpoofed: another domain's server
            // sent it AND DKIM never passed aligned for the
            // From domain) — reportfill closes a sextortion
            // narrative with one plain spoof sentence when,
            // and only when, this holds.
            fromSpoofed: !!(window.SpamAvenger &&
              window.SpamAvenger.fromAddressSpoofed &&
              window.SpamAvenger.fromAddressSpoofed(a)),
            // v1.0.78: the GoDaddy form payload (brand,
            // reported domain, description — the lane's
            // v1.0.77 slices) rides the stash only when
            // the launching lane supplied one (extra);
            // every other lane's stash carries null here
            // and reportfill ignores it.
            godaddy: (extra && extra.godaddy) || null,
            // v1.0.82: the nameabuse form payload (kit,
            // label, reported domain, short evidence),
            // supplied by the registrar lane's nameabuse
            // kits the same way — null for every other
            // lane, ignored by reportfill there.
            nameabuse: (extra && extra.nameabuse) || null,
            // v1.0.88: the AWS form payload (complete
            // header and body, first payload link, short
            // facts narrative for Comments), supplied by
            // the AWS hyperscaler kit the same way — null
            // for every other lane, ignored by reportfill
            // there.
            aws: (extra && extra.aws) || null,
            // v1.0.92: the Cloudflare form payload (the
            // message's URLs, the short facts narrative
            // for the comments box, the composed evidence
            // text for the pane's copy box, the category
            // the button picked, the fronted host),
            // supplied by the link host's Cloudflare lane
            // the same way — null for every other lane,
            // ignored by reportfill there.
            cloudflare: (extra && extra.cloudflare) || null,
            // RC12: the Netcraft form payload (evidence,
            // page URL, domain), supplied by the payload
            // Netcraft leg the same way — null for every
            // other lane, ignored by reportfill there.
            netcraft: (extra && extra.netcraft) || null,
            // 1.0.94: the CleanDNS form payload (the
            // Porkbun kit's per-field slices plus the
            // full original message for the guide's
            // evidence attach), supplied by the
            // registrar lane's Porkbun kit and the
            // payload Registrar leg the same way — null
            // for every other lane, ignored by
            // reportfill there.
            cleandns: (extra && extra.cleandns) || null,
            savedAt: Date.now()
          } };
          // v1.0.95 (Thunderbird): write the stash through the
          // browser promise API first — Thunderbird's native
          // namespace — with the chrome callback as fallback.
          // (Dec 5 live test: the Cloudflare form opened blank,
          // the form tab finding no stash. The fill code is
          // byte-identical to the original extension's code walked live in
          // Firefox, so the handoff — not the fill — is the
          // suspect: a chrome-callback write that never settles
          // in the panel leaves the 800ms timer to open a form
          // with nothing saved. The promise write settles or
          // rejects either way, so the button always knows.)
          var wroteViaBrowser = false;
          try {
            if (typeof browser !== "undefined" && browser.storage &&
                browser.storage.local && browser.storage.local.set) {
              var wp = browser.storage.local.set(stashData);
              if (wp && typeof wp.then === "function") {
                wroteViaBrowser = true;
                wp.then(function () { open(); }, function () {
                  open();
                  setStashStatus("⚠ Couldn't save the report — the " +
                    "form will open blank. You can copy the details " +
                    "from this panel and paste them in.");
                });
              }
            }
          } catch (e) { wroteViaBrowser = false; }
          if (!wroteViaBrowser) {
          chrome.storage.local.set(stashData, function () {
            // v1.0.31: the v1.0.30 callback never checked lastError,
            // so a failed write looked exactly like a saved stash.
            // v1.0.35: the wording is user-facing now — no link
            // counts or storage jargon, just ready / not ready.
            if (chrome.runtime && chrome.runtime.lastError) {
              // Storage failed: open() still runs (a blank
              // form beats a dead button) and the warning is
              // written AFTER it, so the warning — not the
              // Launched line open() sets — is the final word
              // on the status line.
              open();
              setStashStatus("⚠ Couldn't save the report — the " +
                "form will open blank. You can copy the details " +
                "from this panel and paste them in.");
            } else {
              // Stash landed: open() sets the lane's status
              // line to the Launched text itself (public
              // 1.0.72 release, internal build .73 — the
              // v1.0.35-era "Report ready" write that used to
              // stand here is gone; it was never rewritten
              // after the form opened, so the lane never said
              // Launched in-session).
              open();
            }
          });
          }
        } catch (e) {
          open();
          setStashStatus("⚠ Couldn't save the report — " +
            "opening the form blank");
        }
      };
    }
    // v1.0.34: no deep link into the wizard exists — ReportFraud
    // is a client-rendered app and its served HTML has no usable
    // "Report Now" href (checked 2026-10-17) — so the button
    // opens the homepage and reportfill.js's guide line walks the
    // user in from there.
    // v1.0.64 (Michael's call, 2026-10-28, an hour after the
    // Safe Browsing flattening): same shape, same ruling — the
    // FTC section held only its button and the stash status,
    // so the row launches the lane and the status prints
    // underneath the row. The guided walkthrough itself lives
    // in reportfill.js's banner on the FTC site, not here.
    var ftcRow = acc.actionRow("sf-sec-ftc", "sf-btn-blue",
      "Report to FTC",
      stashThenOpen("https://reportfraud.ftc.gov/", ftcStatus.set, "ftc"));
    badgeTargets.ftc = { el: ftcRow.toggle };
    stack.appendChild(ftcStatus.el);
    // v1.0.64 (Michael's call, 2026-10-28): Safe Browsing has no
    // section and no nested button — its panel held nothing but
    // a button repeating the title, a dead click. The row itself
    // launches the lane (stash, then the form opens filled).
    // Its status line lives directly under the row.
    var sbRow = acc.actionRow("sf-sec-sb", "sf-btn-blue",
      "Report to Google Safe Browsing",
      stashThenOpen(
        "https://safebrowsing.google.com/safebrowsing/report_phish/",
        sbStatus.set, "sb"));
    badgeTargets.sb = { el: sbRow.toggle };
    stack.appendChild(sbStatus.el);
    // v1.0.64 (Michael's call, 2026-10-28): Forward flattens
    // too — its section held only its button. The one adaptation:
    // that button is a live status surface (Opening\u2026 /
    // addressed / failure states), so the row's label span takes
    // over the job and the row keeps the button's established
    // id, sf-fwd-phish, which tbForwardPhish looks up.
    var fwdRow = acc.actionRow("sf-sec-fwd", "sf-btn-green",
      "Forward phish to APWG + CISA",
      function () { tbForwardPhish(); }, "sf-fwd-phish", "");
    badgeTargets.fwd = { el: fwdRow.toggle };
    // v1.0.66: Forward gets a status line under its row, exactly
    // like FTC / Safe Browsing. The row's own label is a live
    // status surface owned by tbForwardPhish (addressed /
    // failure states, 12s re-arm), so the persistent launched
    // note cannot live there — it would be eaten by the re-arm.
    var fwdStatus = mkStashStatus("sf-fwd-status");
    stack.appendChild(fwdStatus.el);
    // The Google-report lane has no Outlook equivalent and
    // exists only in the big-provider case that builds the
    // button. v1.0.99 panel-clarity-2 (Michael's live test,
    // Dec 25 2026): "Why do we have a black message above it
    // saying report phishing to Google? It's already on the
    // button." The section heading repeated its lone button
    // verbatim, so the heading is gone — the button stands
    // alone as a green stack row (the FTC/Safe Browsing/
    // Forward shape), badge riding the button itself.
    // Audit the same evening: every other section heading
    // adds information its buttons don't carry (which desk,
    // which form, what the lane is for); this was the only
    // verbatim heading/button pair.
    if (reportPhishBtn) {
      reportPhishBtn.className += " sf-acc-toggle";
      badgeTargets.google = { els: [reportPhishBtn] };
      stack.appendChild(reportPhishBtn);
      // v1.0.66: launched-status line for the Google lane,
      // under the button.
      googleStatusEl = h("p", { "class": "sf-fine sf-status",
        "id": "sf-google-status" }, "");
      stack.appendChild(googleStatusEl);
    }
    // v1.0.66: preset every lane's launched indicator from the
    // stored history for THIS message. Async and best-effort:
    // no record (or no storage) leaves the panel exactly as it
    // rendered. saPresetText never overwrites a status a fresh
    // click in this session already wrote, and no lane is ever
    // disabled — re-running a lane stays possible.
    saLoadLaunched(saStorageLocal(), msgKey, function (rec) {
      // `rec` may be null — the presets below all no-op on a
      // missing record, and the already-reported check still runs:
      // Thunderbird's own state outranks the store.
      function preset(el, lane) {
        if (!el) return;
        var t = saPresetText(el.textContent, rec, lane);
        if (t) el.textContent = t;
      }
      // RC15/RC16: no lane presets a launched LINE anymore
      // — the stored history reaches the panel through the
      // badge pass below alone. The Google lane's status
      // element STAYS: it carries the "Already reported
      // to Google \u2713" state, not a launched line.
      preset(googleStatusEl, "google");
      // v1.0.66-test2: badges on the outer controls, alongside
      // the status lines above. badgeTargets is consulted HERE,
      // at callback time — the registry is a live object the
      // rest of this synchronous render keeps filling, and the
      // storage callback only fires once the render has run to
      // completion, so every registered lane's target is present
      // by now. v1.0.66-test4: pid's registered target is its
      // section toggle, badged HERE straight from the stored
      // record — the mirror path for a return visit where the
      // section is never expanded this session, so the badge on
      // the collapsed toggle is the only sign the lane ran. The
      // green demand button itself is built later and presets
      // its own badge (re-mirroring this same timestamp onto
      // the toggle) in renderDemandStep. v1.0.66-test5:
      // complaint's registry entry carries BOTH its inner
      // button and its toggle, so this same pass presets the
      // button's badge and the toggle's mirror from the one
      // stored complaint timestamp.
      if (rec) {
        Object.keys(rec).forEach(function (lane) {
          if (typeof rec[lane] === "number") {
            applyLaunchedBadge(lane, rec[lane]);
          }
        });
      }
      // Thunderbird's true state: if the open message already carries
      // the "You reported this message as phishing" banner, the
      // Google lane is done whether or not our store knows it —
      // say so, and remember it for next time.
      if (googleStatusEl && (document.body.textContent || "").indexOf(
            "reported this message as phishing") !== -1) {
        googleStatusEl.textContent = "Already reported to Google \u2713";
        recordLaunched("google");
        // The badge title carries the already-reported wording;
        // its text uses the stored launch time when there is
        // one, else a bare check.
        applyLaunchedBadge("google",
          (rec && typeof rec.google === "number") ? rec.google : null,
          true);
      }
    });
    body.appendChild(h("p", { "class": "sf-fine" },
      "Nothing is sent automatically. You review and send the complaint yourself."));

    // v1.0.49: "Your data in their hands" — a formal data-deletion
    // demand to the company behind this email, generated by
    // lib/demand.js from the user's own stored details. The
    // finished letter opens in the user's own Thunderbird compose —
    // they review and send it themselves; nothing is ever
    // auto-sent. If the user's details were never saved, the
    // section shows the shared mini-form (same storage keys as
    // the popup) instead of the demand button.
    // v1.0.51: the section lives at the BOTTOM of the panel,
    // below "Also report it" and the closing fine print, in its
    // own ruled-off zone. The report flow above is for strangers
    // and scammers; this one ends a relationship with a company
    // the user once dealt with, and Michael's live test said it
    // must not read as one more row of the attack flow. The
    // explainer copy says exactly that.
    // v1.0.52: the zone starts COLLAPSED behind a toggle bar
    // built exactly like the "Show details" toggle (same
    // .sf-details-toggle chrome, same glyph flip and
    // aria-expanded bookkeeping) but independent of it — every
    // fresh render starts collapsed, whatever the details
    // toggle's state. The label is Michael's wording: it names
    // the user's situation, not a metaphor.
    // v1.0.53: two live-test refinements — the details form is
    // ZIP-only (the state picker is gone from lib/demand.js;
    // the ZIP derives the state or the letter goes general),
    // and the demand step sanity-checks the Send-to domain's
    // mail servers (lib/demand.js checkRecipientMx, DNS-over-
    // HTTPS) in an advisory status line under the field. The
    // check never disables the compose button: the user
    // reviews and sends, same as everything else here.
    // The recipient itself is a ranked candidate list
    // (lib/demand.js demandCandidates): privacy@<domain> did
    // not exist at the first real target (civicdialogues.org,
    // hand-checked), so the sender's own mailbox — root twin
    // first, then the exact address — outranks the guess.
    // v1.0.54: the chip row also offers the role mailboxes
    // companies actually staff at the root domain (contact@,
    // info@, support@ — lib/demand.js demandChips, capped at
    // 6): Civic Dialogues' footer and its privacy notice §6.6
    // both designate contact@<root> for data requests. And the
    // website lookup is framed as an errand, not just a link:
    // an "Open <domain>'s website" button plus one instruction
    // line (footer / Privacy Policy / paste it in) REPLACING
    // the v1.0.53 hint paragraph — the privacy@ point is
    // folded into the instruction's last clause instead of
    // stacked as a second hint.
    // v1.0.55: Michael's live-test verdicts — the whole guess
    // system is DELETED (no default, no chips: the first real
    // letter nearly went out to a guessed info@). The toggle
    // goes BLUE with "unwanted" bolded, so the section
    // advertises itself. Send-to starts EMPTY in all cases.
    // The sender root domain's RDAP registration record
    // (lib/demand.js fetchRegistrationContact) is consulted,
    // and a contact found there is offered as ONE clickable
    // suggestion row — never auto-filled, because registrar
    // contacts are iffy (and known dead ends like Amazon
    // Registrar's AWS abuse desk are hard-excluded in
    // lib/demand.js, so they never even surface). Otherwise
    // the website errand is the story: Joe finds the published
    // address and pastes it in. An empty To can no longer open a compose: the Open
    // button focuses the field and flashes the instruction
    // line instead. The letter is always addressed to the
    // company behind the SENDER domain — never renamed to a
    // registrar the RDAP record happened to surface.
    // v1.0.64: two changes (Michael's rulings, Oct 27–28).
    // (1) The RDAP registration-contact suggestion is REMOVED —
    // the fetch, the suggestion row, and the "Looking up the
    // domain's registration contact…" status text are all gone
    // (Outlook v1.2.3 parity): a deletion demand goes to the
    // company that emailed the user, at the address it
    // publishes — never to a registrar's abuse desk, which
    // belongs to the complaint lane only. lib/demand.js keeps
    // fetchRegistrationContact on the shelf; nothing in this
    // panel calls it anymore. The website errand below is the
    // only guidance path, and Send-to still starts EMPTY.
    // (2) The section is an accordion section now: the
    // .sf-fight zone and its toggle are retired, the section
    // toggle owns visibility, and the flow renders into the
    // section's panel unchanged.
    (function () {
      var D = (typeof window !== "undefined") ? window.SpamDemand : null;
      if (!D) return;
      // v1.0.64: the accordion section toggle replaces the
      // retired .sf-fight zone + fight toggle. It stays BLUE
      // with "unwanted" BOLDED (Michael's v1.0.55 call: the
      // collapsed section has to advertise itself, and blue
      // is this panel's "you have a move here" color; the bold
      // word is the one Joe is scanning for). The demand flow
      // renders into the section's panel.
      // RC07/RC08: the PID lane wears full-strength
      // SLATE (it is not a report), with a hairline
      // divider directly above it; PID + divider sit at
      // the absolute bottom of the stack, below Blocked.
      // RESTORED Dec 21 2026 (Michael walking the
      // cleaned RC08 panel): the cleanup flattened this
      // section into heading + explainers + form on the
      // face; he ruled it back to the slate collapsed
      // bar — "that should be the slate colored button
      // which got torn out somehow." Deliberate
      // exception to the flatten rule; the collapsed
      // option exists for this section alone. Do not
      // re-flatten it.
      stack.appendChild(h("hr", { "class": "sf-pid-divider",
        "id": "sf-pid-divider" }));
      var pidSec = acc.section("sf-sec-pid", "sf-btn-slate",
        ["Not Spam but still ", h("b", null, "unwanted"), "?"],
        { collapsed: true });
      // v1.0.66-test4 (Michael's follow-up call after the
      // test3 live test): this blue toggle carries a
      // DISPLAY-ONLY MIRROR of the PID badge. History: test2
      // badged this toggle as the lane's primary mark; test3
      // (Michael's call) removed it — the ✓ belonged on the
      // green "Open in Thunderbird" action button (sf-demand-open)
      // alone; test4 restores the toggle badge as a mirror of
      // that same badge, so the collapsed section still shows
      // the lane was launched. The mirror is registered here
      // and badged from the stored record by the render-end
      // history callback; the demand step re-mirrors the same
      // timestamp when it presets the green button, and the
      // button's click handler mirrors its click moment onto
      // both. This toggle remains a pure expand/collapse
      // control as a TRIGGER: it only ever DISPLAYS the badge
      // — recording stays exclusively on the green button.
      badgeTargets.pid = { el: pidSec.toggle };
      var wrap = h("div", { "class": "sf-demand" });
      pidSec.panel.appendChild(wrap);

      // v1.0.51: the explainer both section states show — the
      // report flow above is for strangers; this section is for a
      // company the user once had a relationship with.
      var EXPLAINER = "The buttons above are for strangers and " +
        "scammers. This one is for a company you once dealt with — " +
        "signed up, bought something, or clicked 'accept' on a " +
        "terms box years ago. Their email may be perfectly legal " +
        "and still unwanted. If you want the relationship over " +
        "and your data gone, this drafts a formal deletion demand " +
        "using your state's privacy law.";

      function renderDetailsForm() {
        clearEl(wrap);
        wrap.appendChild(h("b", null, "Your data in their hands"));
        wrap.appendChild(h("p", { "class": "sf-demand-intro" },
          EXPLAINER));
        wrap.appendChild(h("p", { "class": "sf-fine" },
          "It needs your details once to fill the letter in \u2014 " +
          "they stay in your browser and are used for nothing else."));
        wrap.appendChild(D.buildDetailsForm(function (saved) {
          renderDemandStep(saved);
        }));
      }

      function renderDemandStep(det) {
        clearEl(wrap);
        wrap.appendChild(h("b", null, "Your data in their hands"));
        wrap.appendChild(h("p", { "class": "sf-demand-intro" },
          EXPLAINER));
        var senderDom = D.registrableDomain(a.senderDomain || "");
        var step = h("div", { "class": "sf-demand-step" });
        step.style.display = "none";
        var draftBtn = h("button", { id: "sf-demand-draft",
          "class": "sf-btn-green", "type": "button" },
          "Draft a data-deletion demand");
        wrap.appendChild(h("div", { "class": "sf-actions" }, draftBtn));
        wrap.appendChild(h("p", { "class": "sf-fine sf-demand-sub" },
          "\u2014 opens in Thunderbird, just review + Send"));
        wrap.appendChild(step);
        draftBtn.addEventListener("click", function () {
          var open = step.style.display !== "none";
          step.style.display = open ? "none" : "";
          draftBtn.textContent = open ? "Draft a data-deletion demand"
            : "Hide the demand \u25BE";
          if (!open) runMxCheck();
        });

        step.appendChild(h("div", { "class": "sf-row" },
          h("span", null, "Send to")));
        // v1.0.55: NO guessed default, NO auto-fill — the field
        // starts EMPTY in all cases. It gets its value only
        // from the user's own paste (the website errand below).
        // The placeholder says where the address should come
        // from.
        var toField = h("input", { "class": "sf-input",
          "type": "text", "aria-label": "Demand recipient" });
        toField.placeholder = "Paste the address from their website";
        step.appendChild(toField);

        // v1.0.53: advisory mail-server sanity check under the
        // Send-to field. Says whether the recipient DOMAIN has
        // mail servers at all (a mailbox can never be proven
        // from a browser, and the copy says so). Advisory only —
        // nothing here ever disables the compose button.
        var mxEl = h("p", { "class": "sf-demand-mx" }, "");
        mxEl.style.display = "none";
        step.appendChild(mxEl);
        var mxTimer = null;
        var mxSeq = 0;
        function setMx(kind, text) {
          mxEl.textContent = text || "";
          mxEl.className = "sf-demand-mx" +
            (kind ? " sf-mx-" + kind : "");
          mxEl.style.display = text ? "" : "none";
        }
        function runMxCheck() {
          var dom = D.mxDomainOf(toField.value);
          var seq = ++mxSeq;
          if (!dom) { setMx("", ""); return; }
          setMx("muted", "Checking whether " + dom +
            " can receive email\u2026");
          D.checkRecipientMx(toField.value).then(function (res) {
            // A newer check (or an edit since) supersedes this one.
            if (seq !== mxSeq) return;
            if (D.mxDomainOf(toField.value) !== dom) return;
            var cls = res.kind === "ok" ? "ok"
              : res.kind === "error" ? "muted"
              : res.kind === "none" ? "" : "warn";
            setMx(cls, res.text);
          }).catch(function () {
            // checkRecipientMx never rejects by design; this is
            // belt-and-braces so the panel can never throw here.
            if (seq === mxSeq) {
              setMx("muted", "Couldn't check " + dom +
                "'s mail servers \u2014 the address is a best guess.");
            }
          });
        }
        function scheduleMxCheck() {
          if (mxTimer) clearTimeout(mxTimer);
          mxTimer = setTimeout(runMxCheck, 600);
        }
        toField.addEventListener("input", scheduleMxCheck);

        // v1.0.54: the website lookup as an explicit errand.
        // A plain link-out to the sender's root domain (no new
        // permissions — it just opens their homepage) plus one
        // instruction line saying what to hunt for and where
        // the find goes. This block REPLACES the v1.0.53 hint
        // paragraph; the privacy@ point survives folded into
        // the instruction's last clause.
        // v1.0.55: with the guess system gone, this errand is
        // the primary way the field gets filled.
        // v1.0.64: with the RDAP suggestion gone too, it is
        // the ONLY way — by design. The instruction line is
        // kept in a variable: the empty-To guard on the Open
        // button flashes it (flashInstr).
        var instrEl = null;
        if (senderDom) {
          var lookupBtn = h("button", { "class": "sf-lookup-btn",
            "type": "button" },
            "Open " + senderDom + "'s website \u2197");
          lookupBtn.addEventListener("click", function () {
            window.open("https://" + senderDom + "/",
              "_blank", "noopener");
          });
          step.appendChild(lookupBtn);
          instrEl = h("p", { "class": "sf-fine sf-demand-instr" },
            "Look for an email address in the footer or on " +
            "their Privacy Policy page. If you find one, paste " +
            "it into the Send to box above \u2014 a published " +
            "address beats any guess we can make, and privacy@ " +
            "is almost always a guess.");
          step.appendChild(instrEl);
        }

        var instrFlashTimer = null;
        function flashInstr() {
          if (!instrEl) return;
          instrEl.classList.remove("sf-flash");
          void instrEl.offsetWidth; // restart the highlight
          instrEl.classList.add("sf-flash");
          if (instrFlashTimer) clearTimeout(instrFlashTimer);
          instrFlashTimer = setTimeout(function () {
            instrEl.classList.remove("sf-flash");
          }, 1800);
        }

        var letterBox = h("div", {});
        letterBox.style.display = "none";
        var letterTa = h("textarea", {});
        letterTa.readOnly = true;
        letterBox.appendChild(letterTa);
        var pToggle = h("button", {
          "class": "sf-details-toggle", "type": "button",
          "aria-expanded": "false"
        }, "Preview the letter \u25B8");
        pToggle.addEventListener("click", function () {
          var open = letterBox.style.display !== "none";
          letterBox.style.display = open ? "none" : "";
          pToggle.textContent = open ? "Preview the letter \u25B8"
            : "Hide letter \u25BE";
          pToggle.setAttribute("aria-expanded", open ? "false" : "true");
        });
        step.appendChild(pToggle);
        step.appendChild(letterBox);

        var openBtn = h("button", { id: "sf-demand-open",
          "class": "sf-btn-green", "type": "button" },
          "Open the demand letter in Thunderbird \u2014 " +
          "just click Send");
        // Public 1.0.72 release (internal build .73): the
        // send-as hint rides this lane too — the demand
        // letter opens in a Thunderbird compose like every other
        // lane's send, and it should leave from the address
        // the company's mail was sent to (that is the
        // address whose data the letter demands back). The
        // hint names it a letter here, not a complaint.
        step.appendChild(h("div", { "class": "sf-actions" }, openBtn));
        // v1.0.66-test3: preset THIS button's launched badge
        // from the stored history. The demand step renders
        // asynchronously (D.loadDetails().then above), possibly
        // AFTER renderResult's own history-load callback already
        // fired. So the check runs here, at build time, keyed by
        // this render's own message key. The panel may have been
        // closed and re-rendered for a different message by the
        // time the storage callback lands — the sfCurrentMsgKey
        // guard drops the stale badge rather than pinning it to
        // a message it doesn't belong to. saBadgeOnElement
        // updates in place, so a record applied twice (this
        // check plus an in-session click) still yields exactly
        // one badge.
        // v1.0.66-test4: the SAME stored timestamp (rec.pid) is
        // also applied to the section toggle — the mirror. The
        // render-end callback may already have badged the
        // toggle from this very record; re-applying the
        // identical value just updates it in place, so the two
        // badges can never show different times.
        saLoadLaunched(saStorageLocal(), msgKey, function (rec) {
          if (sfCurrentMsgKey !== msgKey) return;
          if (rec && typeof rec.pid === "number") {
            saBadgeOnElement(openBtn, "pid", rec.pid, false);
            saBadgeOnElement(pidSec.toggle, "pid", rec.pid, false);
          }
        });
        step.appendChild(h("p", { "class": "sf-fine" },
          "Goes out from you: " + det.name + " (" + det.email + ")" +
          (det.state ? ", " + (D.stateName(det.state) || det.state) : "") +
          ". Details live only in this browser \u2014 change them any " +
          "time from the toolbar popup."));

        // The letter is regenerated alongside recipient changes
        // so the preview always matches what the compose will
        // carry — but its TEXT no longer depends on the To
        // field at all (v1.0.55): it is always addressed to the
        // company behind the SENDER domain. The To address is
        // just transport — an address the user pastes may
        // belong to a registrar (support.aws.com), and the
        // company the demand names must never be renamed to
        // match it.
        var letter = null;
        function refresh() {
          letter = D.buildDemand({
            name: det.name, email: det.email, state: det.state,
            companyDomain: senderDom
          });
          letterTa.value = "Subject: " + letter.subject + "\n\n" + letter.body;
        }
        toField.addEventListener("input", refresh);
        refresh();

        openBtn.addEventListener("click", function () {
          var to = toField.value.trim();
          if (!to) {
            // v1.0.55: an empty To must never open a compose
            // (earlier builds could, on a guessed default the
            // user never saw). Point at the empty field AND
            // flash the errand that fills it.
            toField.focus();
            flashInstr();
            return;
          }
          if (!letter) refresh();
          tbApi.runtime.sendMessage({
            kind: "tb_compose",
            to: to,
            subject: letter.subject,
            body: letter.body
          });
          // v1.0.66-test3: the demand compose actually opened
          // (the empty-To early return above never reaches
          // here) — the PID lane was launched. Record it and
          // badge THIS button in-session.
          // v1.0.66-test4: ONE `now` badges both the button and
          // its mirror on the blue section toggle, so the two
          // always show the identical time. Recording still
          // happens ONLY here, on the green button's click —
          // the toggle displays the mirror but never records.
          var now = Date.now();
          recordLaunched("pid");
          saBadgeOnElement(openBtn, "pid", now, false);
          saBadgeOnElement(pidSec.toggle, "pid", now, false);
        });
      }

      D.loadDetails().then(function (det) {
        if (D.detailsComplete(det)) renderDemandStep(det);
        else renderDetailsForm();
      });
    })();
    // v1.0.83: every synchronous lane is in the stack now —
    // park the domain-trace progress row directly above the
    // PID section, the exact slot placeAbovePid lands the
    // website / registrar sections in when the trace
    // settles (see the trace-row block above).
    if (traceRow) {
      var tracePidToggle = stack.querySelector(
        "#sf-sec-pid-toggle");
      if (tracePidToggle) {
        stack.insertBefore(traceRow, tracePidToggle);
      } else {
        stack.appendChild(traceRow);
      }
    }
    // Public 1.0.72 release (internal build .73): every
    // synchronous lane is in the stack now — flip the
    // Blocked lanes collection live (see addBlockedNote)
    // and rebuild the summary so its sub-block holds
    // whatever the mail lane collected; async gate notes
    // from renderDomainTraceSections refresh it the
    // moment they arrive.
    blockedGroupLive = true;
    refreshSummary();
    regroupLanes();
  }


  var tbApi = typeof browser !== "undefined" ? browser : chrome;
  var tbParams = new URLSearchParams(window.location.search || "");
  var tbIsTab = tbParams.get("tab") === "1";
  var tbMsgId = tbParams.get("messageId") ? Number(tbParams.get("messageId")) : null;
  if (tbIsTab) document.body.classList.add("tb-tab-mode");
  var lastCopied = "";
  if (navigator.clipboard && navigator.clipboard.writeText) {
    var origClip = navigator.clipboard.writeText.bind(navigator.clipboard);
    navigator.clipboard.writeText = function (t) { lastCopied = String(t || ""); return origClip(t); };
  }
  window.open = function (url) {
    var u = String(url || "");
    if (!u) return null;
    try {
      if (u.indexOf("/?view=cm") === 0 || u.indexOf("?view=cm") !== -1) {
        var parsedU = new URL(u, "https://localhost");
        var p = parsedU.searchParams, body = p.get("body") || "";
        if (lastCopied && (!body || body.indexOf("[truncated") !== -1 || lastCopied.length > body.length + 40)) body = lastCopied;
        // v1.0.96 (RC01): the sendMessage promise is
        // RETURNED for compose opens — it resolves when
        // the background's beginNew returns, which is
        // the only honest "the compose filled" signal a
        // caller can wait on (a big body can take a
        // minute or more). Callers that don't wait are
        // unaffected.
        return tbApi.runtime.sendMessage({ kind: "tb_compose", to: p.get("to") || "", cc: p.get("cc") || "", bcc: p.get("bcc") || "", subject: p.get("su") || "", body: body });
      }
      if (u.indexOf("mailto:") === 0) {
        var m = new URL(u);
        return tbApi.runtime.sendMessage({ kind: "tb_compose", to: decodeURIComponent(m.pathname || ""), subject: m.searchParams.get("subject") || "", body: m.searchParams.get("body") || lastCopied || "" });
      }
    } catch (e) {}
    tbApi.runtime.sendMessage({ kind: "tb_open_url", url: u });
    return null;
  };
  var origShowPanel = showPanel;
  showPanel = function () {
    var body = origShowPanel(), head = document.querySelector("#spam-avenger-panel .sf-head"), x = head && head.querySelector(".sf-x");
    if (x) x.addEventListener("click", function () { window.close(); });
    if (head && !tbIsTab) {
      var tb = h("button", { "class": "tb-tab-btn", "type": "button" }, "Open in New Tab");
      tb.addEventListener("click", function () { tbApi.runtime.sendMessage({ kind: "tb_open_tab", messageId: tbMsgId }); });
      if (x) head.insertBefore(tb, x); else head.appendChild(tb);
    }
    return body;
  };
  var panel = null;
  function prog(s) { renderLoading(panel, s); }
  // ATN fix (v1.0.93): the bootstrap load, factored into
  // a reloadable function so the panel's network-lookups
  // opt-in toggle can re-run it for the current message.
  // Before investigate() runs, the "saNetLookups" pref
  // (storage.local, default OFF) is read and handed to
  // BOTH libs' setters — with it off, the libs fetch
  // nothing and runLaneGating returns its null gate, so
  // analyzing a message makes no network requests the
  // user did not consent to.
  function saReadNetLookupsPref() {
    return new Promise(function (resolve) {
      var done = false;
      function finish(v) {
        if (!done) { done = true; resolve(!!v); }
      }
      try {
        if (typeof browser !== "undefined" && browser.storage &&
            browser.storage.local && browser.storage.local.get) {
          var p = browser.storage.local.get("saNetLookups");
          if (p && typeof p.then === "function") {
            p.then(function (res) {
              finish(res && res.saNetLookups);
            }, function () { finish(false); });
            return;
          }
        }
        if (typeof chrome !== "undefined" && chrome.storage &&
            chrome.storage.local) {
          chrome.storage.local.get("saNetLookups", function (res) {
            try {
              if (chrome.runtime && chrome.runtime.lastError) {
                finish(false);
                return;
              }
            } catch (e) {}
            finish(res && res.saNetLookups);
          });
          return;
        }
      } catch (e) {}
      finish(false);
    });
  }
  // The masking pref read, modeled on
  // saReadNetLookupsPref — default ON: any storage
  // failure resolves true (masking is the safe side).
  function saReadMaskRecipientPref() {
    return new Promise(function (resolve) {
      var done = false;
      function finish(v) {
        if (!done) { done = true; resolve(v !== false); }
      }
      try {
        if (typeof browser !== "undefined" && browser.storage &&
            browser.storage.local && browser.storage.local.get) {
          var p = browser.storage.local.get("saMaskRecipient");
          if (p && typeof p.then === "function") {
            p.then(function (res) {
              finish(res ? res.saMaskRecipient : true);
            }, function () { finish(true); });
            return;
          }
        }
        if (typeof chrome !== "undefined" && chrome.storage &&
            chrome.storage.local) {
          chrome.storage.local.get("saMaskRecipient",
            function (res) {
              try {
                if (chrome.runtime && chrome.runtime.lastError) {
                  finish(true);
                  return;
                }
              } catch (e) {}
              finish(res ? res.saMaskRecipient : true);
            });
          return;
        }
      } catch (e) {}
      finish(true);
    });
  }
  function tbLoadMessage() {
    panel = showPanel();
    prog("Reading active message from Thunderbird\u2026");
    tbApi.runtime.sendMessage({ kind: "tb_get_raw", messageId: tbMsgId }).then(function (res) {
      if (!res || res.error || !res.raw) { clearEl(panel); panel.appendChild(h("p", { "class": "sf-warn" }, (res && res.error) || "Select an email in Thunderbird first.")); return null; }
      tbMsgId = res.messageId; window.__TB_ACTIVE_RAW__ = res.raw;
      return saReadNetLookupsPref().then(function (allowed) {
        sfNetLookupsAllowed = !!allowed;
        try {
          if (window.SpamAvenger &&
              window.SpamAvenger.setNetLookupsAllowed) {
            window.SpamAvenger.setNetLookupsAllowed(!!allowed);
          }
        } catch (e) {}
        var maskP = saReadMaskRecipientPref()
          .then(function (mask) {
            sfMaskRecipient = mask !== false;
            try {
              if (window.SpamAvenger &&
                  window.SpamAvenger.setMaskRecipientPref) {
                window.SpamAvenger.setMaskRecipientPref(
                  sfMaskRecipient);
              }
            } catch (e) {}
          });
        try {
          if (window.SpamDemand &&
              window.SpamDemand.setNetLookupsAllowed) {
            window.SpamDemand.setNetLookupsAllowed(!!allowed);
          }
        } catch (e) {}
        return maskP.then(function () {
          return window.SpamAvenger.investigate(
            res.raw.replace(/\r\n/g, "\n"), prog);
        });
      });
    }).then(function (a) { if (a) { window.__TB_ACTIVE_ANALYSIS__ = a; a.originalText = (window.__TB_ACTIVE_RAW__ || "").replace(/\r\n/g, "\n"); renderResult(panel, a); } }).catch(function (err) {
      clearEl(panel); panel.appendChild(h("p", { "class": "sf-warn" }, "Something broke (v" + SF_VERSION + "): " + String((err && err.message) || err)));
    });
  }
  tbLoadMessage();
})();