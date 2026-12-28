//! Tests of the API plugin rules (Stage 1 specification §3-§6). Each refusal
//! is one edit of a pair of files that passes: the unedited pair is its
//! control. All names are fictional.

use super::value::{self, Class, Part};
use super::*;

const STARTER_CAT: &str = include_str!(
    "../../../examples/plugin-starter-api/example_api/catalogs/example_api-0.1.0.catalog.toml"
);
const STARTER_PLG: &str = include_str!(
    "../../../examples/plugin-starter-api/example_api/plugins/example_api-0.1.0.plugin.toml"
);

/// A signed-request catalog with every part the starter does not have: a
/// POST read, XML, a value facet, a precheck, codes and all slot classes.
const CLOUD_CAT: &str = r##"
format = 2
transport = "https"
id = "example_cloud"
version = "1.2.3"

[api]
auth = "aws-sigv4"

[api.bind]
account = { class = "digits", max_len = 12 }
region = { class = "label", max_len = 32 }

[[api.host]]
id = "queue"
name = "queue.{bind.region}.example.com"
signing_name = "queue"

[[api.host]]
id = "store"
name = "store.example.com"
signing_name = "store"

[[op]]
id = "queue_url"
class = "observe"
host = "queue"
method = "POST"
path = []
headers = { content-type = "application/x-amz-json-1.0", x-amz-target = "ExampleQueue.GetQueueUrl" }
body = { json = { QueueName = "{queue}" } }
timeout_secs = 20
slots = { queue = { class = "ident", max_len = 80 } }
status = { "200" = "present" }
success = { json_object = { has = ["/QueueUrl"], without = ["/__type"] } }
error_code = { json = "/__type", after = "#" }
error_map = { "400:QueueDoesNotExist" = "absent" }
read = { effect = "documented", effect_note = "Counts as a request.", action = "GetQueueUrl", reference = "https://docs.example.com/GetQueueUrl" }

[[op]]
id = "days_get"
class = "observe"
host = "store"
method = "GET"
path = ["{bucket}"]
query = { lifecycle = "", owner = "{bind.account}" }
headers = { x-amz-expected-bucket-owner = "{bind.account}" }
timeout_secs = 20
slots = { bucket = { class = "ident", max_len = 63 } }
status = { "200" = "ok", "404" = "absent" }
success = { xml_root = "Lifecycle" }
error_code = { xml = "Error/Code" }
extract = { xml = "Lifecycle/Rule/Days", as = "int", absent_if_missing = true }
read = { effect = "none", reference = "https://docs.example.com/GetLifecycle" }

[[op]]
id = "days_set"
class = "mutate"
host = "store"
method = "PUT"
path = ["{bucket}"]
query = { lifecycle = "" }
headers = { content-type = "application/xml" }
body = { xml = "<Lifecycle xmlns=\"http://store.example.com/doc/\"><Rule><Days>{days}</Days></Rule></Lifecycle>" }
body_digest = "content-md5"
timeout_secs = 20
slots = { bucket = { class = "ident", max_len = 63 }, days = { class = "int", min = 1, max = 3650 } }
status = { "200" = "ok" }
success = { empty = true }
error_code = { xml = "Error/Code" }
rejected = ["400:MalformedXML", "409"]

[[op]]
id = "queue_tag"
class = "mutate"
host = "queue"
method = "POST"
path = []
headers = { content-type = "application/x-amz-json-1.0", x-amz-target = "ExampleQueue.TagQueue" }
body = { json = { Name = "{queue}", Note = "{note}", Full = "q-{queue}", Flag = "{flag}", Zone = "{zone}", Host = "{host_name}", List = [1, true, "x"] } }
timeout_secs = 20
slots = { queue = { class = "ident", max_len = 80 }, note = { class = "text", max_len = 200 }, flag = { class = "bool" }, zone = { class = "hex", max_len = 32 }, host_name = { class = "name", max_len = 253 } }
status = { "200" = "ok" }
success = { json_object = { empty_ok = true } }
"##;

const CLOUD_PLG: &str = r##"
format = 2
transport = "https"
id = "example_cloud"
version = "1.2.3"
requires_core = ["api.https@1", "api.auth.aws_sigv4@1", "api.body.json@1", "api.body.xml@1", "api.read_post@1"]
catalog = { id = "example_cloud", version = "1.2.3" }

[[type]]
name = "example_cloud.lifetime"
fields = { queue = { kind = "ident", max_len = 80 }, bucket = { kind = "ident", max_len = 63 }, days = { kind = "int", min = 1, max = 365 } }
precheck = [{ op = "queue_url", expect = "present" }]
deny = [{ days = 7 }, { bucket = "example-forbidden" }]

[[type.facet]]
name = "days"
observe = "days_get"
want = "field:days"
ensure = { absent = "days_set", differs = "days_set" }

[[type]]
name = "example_cloud.queue"
fields = { queue = { kind = "ident", max_len = 80 }, note = { kind = "text", max_len = 200 }, flag = { kind = "bool" }, zone = { kind = "hex", max_len = 32 }, host_name = { kind = "name", max_len = 100 } }

[[type.facet]]
name = "presence"
observe = "queue_url"
want = "present"
ensure = { present = "queue_tag" }
"##;

fn run(
    cat: &[u8],
    plg: &[u8],
    id: &str,
    version: &str,
) -> std::result::Result<ApiPlugin, Problems> {
    check(&ApiFiles {
        catalog: cat,
        catalog_shown: "C",
        plugin: plg,
        plugin_shown: "P",
        id,
        version,
    })
}

fn starter(cat: &str, plg: &str) -> std::result::Result<ApiPlugin, Problems> {
    run(cat.as_bytes(), plg.as_bytes(), "example_api", "0.1.0")
}

fn cloud(cat: &str, plg: &str) -> std::result::Result<ApiPlugin, Problems> {
    run(cat.as_bytes(), plg.as_bytes(), "example_cloud", "1.2.3")
}

fn edit(s: &str, from: &str, to: &str) -> String {
    assert!(s.contains(from), "the fixture does not have {:?}", from);
    s.replacen(from, to, 1)
}

#[derive(Clone, Copy)]
enum F {
    StarterCat,
    StarterPlg,
    CloudCat,
    CloudPlg,
}
use F::*;

fn edited(f: F, from: &str, to: &str) -> std::result::Result<ApiPlugin, Problems> {
    match f {
        StarterCat => starter(&edit(STARTER_CAT, from, to), STARTER_PLG),
        StarterPlg => starter(STARTER_CAT, &edit(STARTER_PLG, from, to)),
        CloudCat => cloud(&edit(CLOUD_CAT, from, to), CLOUD_PLG),
        CloudPlg => cloud(CLOUD_CAT, &edit(CLOUD_PLG, from, to)),
    }
}

/// Each edit is refused with a message that has every listed text.
fn refused(cases: &[(F, &str, &str, &[&str])]) {
    controls();
    for (f, from, to, want) in cases {
        let p = match edited(*f, from, to) {
            Ok(_) => panic!("accepted: {:?} -> {:?}", from, to),
            Err(p) => p.message(),
        };
        for w in *want {
            assert!(
                p.contains(w),
                "{:?} -> {:?}\n  got: {}\n  want: {}",
                from,
                to,
                p,
                w
            );
        }
        assert!(p.contains("C: ") || p.contains("P: "), "no file: {}", p);
    }
}

fn accepted(cases: &[(F, &str, &str)]) {
    for (f, from, to) in cases {
        if let Err(p) = edited(*f, from, to) {
            panic!("{:?} -> {:?} refused: {}", from, to, p.message());
        }
    }
}

fn controls() {
    for r in [
        starter(STARTER_CAT, STARTER_PLG),
        cloud(CLOUD_CAT, CLOUD_PLG),
    ] {
        match r {
            Ok(p) => assert!(p.warnings.is_empty(), "{:?}", p.warnings),
            Err(p) => panic!("{}", p.message()),
        }
    }
}

#[test]
fn both_fixtures_pass_without_warnings() {
    controls();
}

#[test]
fn kind_ids_and_unknown_keys() {
    refused(&[
        (
            StarterCat,
            "format = 2",
            "format = 1",
            &[
                "C: format is 1",
                "must agree",
                "third-party plugins are format 1 only",
            ],
        ),
        (StarterPlg, "format = 2", "format = 3", &["P: format is 3"]),
        (
            StarterPlg,
            "format = 2",
            "format = \"2\"",
            &["P: format must be 2"],
        ),
        (
            StarterCat,
            "transport = \"https\"\n",
            "",
            &["C: transport = \"https\" is mandatory"],
        ),
        (
            StarterPlg,
            "transport = \"https\"\n",
            "",
            &["P: transport = \"https\" is mandatory"],
        ),
        (
            StarterCat,
            "transport = \"https\"",
            "transport = \"http\"",
            &["C: transport"],
        ),
        (
            StarterCat,
            "id = \"example_api\"",
            "id = \"other_api\"",
            &["C: id and version", "\"example_api\""],
        ),
        (
            StarterPlg,
            "version = \"0.1.0\"",
            "version = \"0.2.0\"",
            &["P: id and version", "\"0.2.0\""],
        ),
        (
            StarterPlg,
            "catalog = { id = \"example_api\"",
            "catalog = { id = \"firewalld\"",
            &["P: catalog names \"firewalld\"", "own catalog"],
        ),
        (
            StarterCat,
            "[api]\n",
            "[api]\nport = 8443\n",
            &["C: [api]: invalid format", "port"],
        ),
        (
            StarterCat,
            "id = \"mode_set\"\n",
            "id = \"mode_set\"\nurl = \"x\"\n",
            &["C: operation mode_set: invalid format", "url"],
        ),
        (
            StarterCat,
            "id = \"mode_get\"\nclass = \"observe\"\n",
            "id = \"mode_get\"\n",
            &["C: operation mode_get", "class"],
        ),
        (
            StarterPlg,
            "want = \"field:mode\"",
            "want = \"field:mode\"\nexpand = true",
            &["P: ", "expand"],
        ),
        (
            StarterPlg,
            "name = \"example_api.project_mode\"\n",
            "name = \"example_api.project_mode\"\nvalidator = \"x\"\n",
            &["P: type example_api.project_mode", "validator"],
        ),
        (
            StarterPlg,
            "{ kind = \"ident\", max_len = 64 }",
            "{ kind = \"ident\", max_len = 64, sensitive = true }",
            &["P: ", "sensitive"],
        ),
        (
            StarterPlg,
            "{ kind = \"ident\", max_len = 64 }",
            "{ kind = \"ident\", max_len = 64, default = \"x\" }",
            &["P: ", "default"],
        ),
    ]);
}

#[test]
fn capabilities_are_checked_before_everything_else() {
    refused(&[
        (
            StarterPlg,
            "\"api.https@1\", ",
            "",
            &["P: requires_core: \"api.https@1\" is missing"],
        ),
        (
            StarterPlg,
            "\"api.auth.bearer@1\", ",
            "",
            &["\"api.auth.bearer@1\" is missing", "api.auth is \"bearer\""],
        ),
        (
            StarterPlg,
            ", \"api.body.json@1\"",
            "",
            &["\"api.body.json@1\" is missing", "account_get"],
        ),
        (
            CloudPlg,
            "\"api.auth.aws_sigv4@1\", ",
            "",
            &["\"api.auth.aws_sigv4@1\" is missing"],
        ),
        (
            CloudPlg,
            "\"api.body.xml@1\", ",
            "",
            &["\"api.body.xml@1\" is missing", "days_get"],
        ),
        (
            CloudPlg,
            ", \"api.read_post@1\"",
            "",
            &["\"api.read_post@1\" is missing", "queue_url"],
        ),
        (
            StarterPlg,
            "api.https@1",
            "api.https@2",
            &[
                "does not have the capability api.https@2",
                "it has: api.https@1",
            ],
        ),
        (
            StarterPlg,
            "\"api.https@1\"",
            "\"api.https@1\", \"api.observed@1\"",
            &["api.observed@1 is reserved"],
        ),
        (
            StarterPlg,
            "\"api.https@1\"",
            "\"api.https@1\", \"api.value.map@1\"",
            &["reserved"],
        ),
        (
            StarterPlg,
            "\"api.https@1\"",
            "\"api.https@1\", \"api.value.list@1\"",
            &["reserved"],
        ),
        (
            StarterPlg,
            "\"api.https@1\"",
            "\"api.https@1\", \"api.https@1\"",
            &["different texts"],
        ),
        (
            StarterPlg,
            "\"api.https@1\"",
            "\"api.https\"",
            &["not of the form name@N"],
        ),
        (
            StarterPlg,
            "\"api.https@1\"",
            "\"api.https@01\"",
            &["not of the form name@N"],
        ),
        (StarterPlg, "\"api.https@1\"", "1", &["must be a list"]),
        (
            StarterPlg,
            "requires_core = [\"api.https@1\", \"api.auth.bearer@1\", \"api.body.json@1\"]",
            "requires_core = []",
            &["must be a list"],
        ),
        (
            StarterPlg,
            "requires_core",
            "# requires_core",
            &["requires_core must be a list"],
        ),
    ]);
    // An unknown capability is named, not the unknown keys that come with it.
    let plg = edit(STARTER_PLG, "api.https@1", "api.future@1");
    let plg = edit(&plg, "want =", "future_key = 1\nwant =");
    let cat = edit(STARTER_CAT, "[api]\n", "[api]\nfuture_key = 1\n");
    let m = starter(&cat, &plg).unwrap_err().message();
    assert!(m.contains("api.future@1"), "{}", m);
    assert!(!m.contains("future_key"), "{}", m);
    // A listed capability nothing needs is a warning.
    let p = edited(
        StarterPlg,
        "\"api.https@1\"",
        "\"api.https@1\", \"api.body.xml@1\"",
    )
    .unwrap();
    assert!(p.warnings[0].contains("api.body.xml@1"), "{:?}", p.warnings);
    // Only a Sinter with the feature `api` runs any, and then only these.
    let runs: Vec<&str> = CAPABILITIES
        .iter()
        .filter(|c| c.execution)
        .map(|c| c.name)
        .collect();
    let want: &[&str] = if READS {
        &[
            "api.https",
            "api.auth.bearer",
            "api.auth.aws_sigv4",
            "api.body.json",
            "api.body.xml",
            "api.list",
            "api.read_only",
            "api.within",
        ]
    } else {
        &[]
    };
    assert_eq!(runs, want);
    assert!(CAPABILITIES.iter().all(|c| c.schema));
}

#[test]
fn a_capability_version_is_digits_only() {
    let with = |v: &str| {
        edited(StarterPlg, "\"api.https@1\"", &format!("\"{}\"", v))
            .map(|_| ())
            .map_err(|p| p.message())
    };
    for bad in [
        "api.https@+1",
        "api.https@01",
        "api.https@",
        "api.https@1 ",
        "api.https@-1",
        "api.https@\u{661}",
    ] {
        let m = with(bad).unwrap_err();
        assert!(m.contains("is not of the form name@N"), "{}: {}", bad, m);
    }
    assert_eq!(with("api.https@1"), Ok(()));
}

#[test]
fn api_section_bindings_and_hosts() {
    let host = |n: &str| format!("name = \"{}\"", n);
    let h = "name = \"api.example.com\"";
    for bad in [
        "localhost",
        "a.localhost",
        "printer.local",
        "db.internal",
        "nas.home.arpa",
        "x.lan",
        "y.intranet",
        "z.corp",
        "com",
        "api.example.com:8443",
        "https://api.example.com",
        "api.example.com/v1",
        "user@api.example.com",
        "*.example.com",
        "192.0.2.1",
        "169.254.169.254",
        "[2001:db8::1]",
        "0x7f.1",
        "API.example.com",
        "api..example.com",
        ".example.com",
        "api.example.com.",
        "-a.example.com",
        "a-.example.com",
        "a_b.example.com",
        "metadata.example.com",
        "sts.amazonaws.com",
        "sts.us-east-1.amazonaws.com",
        "sts-fips.us-east-1.amazonaws.com",
        "sso.eu-west-1.amazonaws.com",
        "oidc.eu-west-1.amazonaws.com",
        "portal.sso.eu-west-1.amazonaws.com",
        "iam.amazonaws.com",
        "sts.eu-west-1.api.aws",
        "global.sts.amazonaws.com",
        "vpce-1.sts.us-east-1.vpce.amazonaws.com",
        "x.sso-fips.us-east-1.amazonaws.com",
        "signin.aws.amazon.com",
        "eu.signin.aws",
        "sts.cn-north-1.amazonaws.com.cn",
        "a.b.c.d.e.f.g.example.com",
        "{bind.account_id}.example.com",
        "{bind.nothing}.example.com",
        "{project}.example.com",
        "api.{bind.account_id}.com",
        "x{bind.account_id}.example.com",
        "api.example.{bind.account_id}",
        "",
        "ex\u{e4}mple.com",
    ] {
        let m = match edited(StarterCat, h, &host(bad)) {
            Ok(_) => panic!("host {:?} was accepted", bad),
            Err(p) => p.message(),
        };
        assert!(m.contains("C: host \"main\": name"), "{}: {}", bad, m);
    }
    for good in [
        "example.com",
        "a.b.c.d.e.f.example.com",
        "x-1.example.com",
        "sts.example.com",
        "iam-docs.amazonaws.com",
        "sqs.eu-west-1.amazonaws.com",
        "sts.example.com",
        "localhost.example.com",
    ] {
        accepted(&[(StarterCat, h, &host(good))]);
    }
    let label = "[api.bind]\ntenant = { class = \"label\", max_len = 20 }\n";
    let c = edit(STARTER_CAT, "[api.bind]\n", label);
    assert!(starter(
        &edit(&c, h, &host("{bind.tenant}.example.com")),
        STARTER_PLG
    )
    .is_ok());
    let m = starter(&edit(&c, h, &host("api.{bind.tenant}.com")), STARTER_PLG).unwrap_err();
    assert!(m.message().contains("last two labels must be literal"));

    refused(&[
        (StarterCat, "auth = \"bearer\"", "auth = \"basic\"", &["[api]: auth is \"basic\"", "\"bearer\" or \"aws-sigv4\""]),
        (StarterCat, "class = \"hex\", max_len = 32", "class = \"text\", max_len = 32", &["[api.bind] \"account_id\"", "cannot be class text"]),
        (StarterCat, "class = \"hex\", max_len = 32", "class = \"bool\"", &["[api.bind] \"account_id\"", "cannot be"]),
        (StarterCat, "class = \"hex\", max_len = 32", "class = \"port\", max_len = 32", &["class must be ident, name"]),
        (StarterCat, "[api.bind]\n", "[api.bind]\nBad = { class = \"hex\", max_len = 3 }\n", &["[api.bind] \"Bad\""]),
        (StarterCat, "[api.bind]\n", "[api.bind]\nb1 = { class = \"hex\", max_len = 3 }\nb2 = { class = \"hex\", max_len = 3 }\nb3 = { class = \"hex\", max_len = 3 }\nb4 = { class = \"hex\", max_len = 3 }\nb5 = { class = \"hex\", max_len = 3 }\nb6 = { class = \"hex\", max_len = 3 }\nb7 = { class = \"hex\", max_len = 3 }\nb8 = { class = \"hex\", max_len = 3 }\n", &["at most 8 names"]),
        (StarterCat, h, "name = \"api.example.com\"\nsigning_name = \"x\"", &["signing_name is only for"]),
        (StarterCat, "[[api.host]]\n", "[[api.host]]\nid = \"spare\"\nname = \"b.example.com\"\n[[api.host]]\n", &["host \"spare\": no operation uses this host"]),
        (StarterCat, "[[api.host]]\n", "[[api.host]]\nid = \"main\"\nname = \"b.example.com\"\n[[api.host]]\n", &["host \"main\": id must be a different name"]),
        (StarterCat, "[[api.host]]\nid = \"main\"\nname = \"api.example.com\"\n", "", &["[[api.host]]: 1 to 4 entries"]),
        (CloudCat, "signing_name = \"store\"\n", "", &["host \"store\": signing_name is mandatory"]),
        (CloudCat, "signing_name = \"store\"", "signing_name = \"Store\"", &["signing_name must be"]),
        (CloudCat, "max_len = 12", "max_len = 13", &["needs account = "]),
        (CloudCat, "region = { class = \"label\", max_len = 32 }", "", &["needs region = "]),
        (CloudCat, "name = \"store.example.com\"", "name = \"{bind.account}.example.com\"", &["must be of class label"]),
    ]);
    // A binding nothing uses is a warning.
    let p = starter(&c, STARTER_PLG).unwrap();
    assert!(p.warnings[0].contains("\"tenant\""), "{:?}", p.warnings);
}

#[test]
fn operations_method_path_query_and_slots() {
    let seg = "\"projects\"";
    refused(&[
        (StarterCat, "id = \"mode_set\"", "id = \"mode_get\"", &["operation \"mode_get\": id must be different"]),
        (StarterCat, "id = \"mode_set\"", "id = \"Mode-Set\"", &["operation \"Mode-Set\": id must be"]),
        (StarterCat, "class = \"mutate\"", "class = \"validator\"", &["operation \"mode_set\": class is \"validator\""]),
        (StarterCat, "host = \"main\"", "host = \"other\"", &["host \"other\" is not the id"]),
        (StarterCat, "method = \"GET\"", "method = \"DELETE\"", &["operation \"account_get\": method is \"DELETE\"", "GET, HEAD, POST"]),
        (StarterCat, "method = \"PUT\"", "method = \"GET\"", &["operation \"mode_set\": method is \"GET\"", "PUT, PATCH, POST, DELETE"]),
        (StarterCat, "method = \"PUT\"", "method = \"put\"", &["method is \"put\""]),
        (StarterCat, "method = \"PUT\"", "method = \"CONNECT\"", &["method is \"CONNECT\""]),
        (StarterCat, seg, "\"..\"", &["path: \"..\" is not a segment"]),
        (StarterCat, seg, "\".\"", &["path: \".\" is not a segment"]),
        (StarterCat, seg, "\"\"", &["path: \"\" is not a segment"]),
        (StarterCat, seg, "\"a/b\"", &["one list item per segment"]),
        (StarterCat, seg, "\"a%2Fb\"", &["is not a segment"]),
        (StarterCat, seg, "\"a?b\"", &["is not a segment"]),
        (StarterCat, seg, "\"p-{project}\"", &["whole value"]),
        (StarterCat, seg, "\"{\"", &["literal brace"]),
        (StarterCat, seg, "\"{bind.nothing}\"", &["{bind.nothing} is not a valid [api.bind] name"]),
        (StarterCat, seg, "\"{nothing}\"", &["{nothing} is used but not defined in slots"]),
        (StarterCat, seg, "\"a\",\"a\",\"a\",\"a\",\"a\",\"a\",\"a\",\"a\",\"a\",\"a\",\"a\",\"a\",\"a\"", &["at most 16 segments"]),
        (StarterCat, "slots = { project = { class = \"ident\", max_len = 64 } }", "slots = { project = { class = \"ident\", max_len = 64 }, extra = { class = \"bool\" } }", &["\"extra\" is defined but not used"]),
        (StarterCat, "slots = { project = { class = \"ident\", max_len = 64 } }", "slots = { project = { class = \"text\", max_len = 64 } }", &["operation \"mode_get\": path: \"{project}\" is of class text"]),
        (StarterCat, "slots = { project = { class = \"ident\", max_len = 64 } }", "slots = { project = { class = \"enum\", values = [\"..\"] } }", &["enum values \".\" and \"..\""]),
        (StarterCat, "slots = { project = { class = \"ident\", max_len = 64 } }", "slots = { project = { class = \"ident\", max_len = 129 } }", &["slots: \"project\": class ident needs max_len, a number from 1 to 128"]),
        (StarterCat, "timeout_secs = 10", "timeout_secs = 0", &["timeout_secs must be 1 to 60"]),
        (StarterCat, "timeout_secs = 10", "timeout_secs = 61", &["timeout_secs must be 1 to 60"]),
        (CloudCat, "query = { lifecycle = \"\" }", "query = { \"a b\" = \"\" }", &["query: the key \"a b\""]),
        (CloudCat, "query = { lifecycle = \"\" }", "query = { a = \"x{bucket}\" }", &["query: the value of \"a\"", "whole value"]),
        (CloudCat, "query = { lifecycle = \"\" }", "query = { a = \"\\u0007\" }", &["printable ASCII"]),
        (CloudCat, "query = { lifecycle = \"\" }", "query = { a = \"1\", b = \"1\", c = \"1\", d = \"1\", e = \"1\", f = \"1\", g = \"1\", h = \"1\", i = \"1\" }", &["query: at most 8 keys"]),
    ]);
    // 48 operations pass, 49 do not.
    let op = |i: usize| {
        format!("\n[[op]]\nid = \"extra_{}\"\nclass = \"mutate\"\nhost = \"main\"\nmethod = \"DELETE\"\npath = []\ntimeout_secs = 60\nstatus = {{ \"204\" = \"ok\" }}\nsuccess = {{ empty = true }}\n", i)
    };
    let many = |n: usize| STARTER_CAT.to_string() + &(0..n).map(op).collect::<String>();
    let p = starter(&many(45), STARTER_PLG).unwrap();
    assert_eq!(p.warnings.len(), 45, "unused operations are warnings");
    let m = starter(&many(46), STARTER_PLG).unwrap_err().message();
    assert!(m.contains("1 to 48 operations"), "{}", m);
}

#[test]
fn headers_and_bodies() {
    let ct = "headers = { content-type = \"application/json\" }";
    let bj = "body = { json = { mode = \"{mode}\" } }";
    let deep = |n: usize| {
        let mut s = "\"{mode}\"".to_string();
        for _ in 0..n {
            s = format!("{{ a = {} }}", s);
        }
        format!("body = {{ json = {} }}", s)
    };
    accepted(&[
        (StarterCat, bj, &deep(8)),
        (StarterCat, bj, "body = { json = { mode = \"{mode}\", s = \"a-{project}-b\", acct = \"{bind.account_id}\" } }"),
        (StarterCat, ct, "headers = { accept = \"application/json\" }"),
    ]);
    refused(&[
        (StarterCat, bj, &deep(9), &["body.json: at most 8 levels"]),
        (
            StarterCat,
            bj,
            "body = { json = { mode = \"{mode}\", n = 1.5 } }",
            &["decimal number or a date"],
        ),
        (
            StarterCat,
            bj,
            "body = { json = { mode = \"{mode}\", n = 2026-01-01 } }",
            &["decimal number or a date"],
        ),
        (
            StarterCat,
            bj,
            "body = { json = { mode = \"{mode}\", \"{project}\" = 1 } }",
            &["the key \"{project}\" must be a literal"],
        ),
        (
            StarterCat,
            bj,
            "body = { json = { mode = \"{mode}\", x = \"a}b\" } }",
            &["literal brace"],
        ),
        (
            StarterCat,
            bj,
            "body = { json = { mode = \"{mode}\", x = \"a\\u202Eb\" } }",
            &["bidirectional"],
        ),
        (
            StarterCat,
            bj,
            "body = { json = { mode = \"{mode}\" }, xml = \"<a/>\" }",
            &["exactly one of json and xml"],
        ),
        (
            StarterCat,
            bj,
            "body = {}",
            &["exactly one of json and xml"],
        ),
        (
            StarterCat,
            ct,
            "headers = { Content-Type = \"application/json\" }",
            &["\"Content-Type\" is not allowed", "lower case"],
        ),
        (
            StarterCat,
            ct,
            "headers = { authorization = \"x\" }",
            &["\"authorization\" is not allowed"],
        ),
        (
            StarterCat,
            ct,
            "headers = { host = \"x\" }",
            &["\"host\" is not allowed"],
        ),
        (
            StarterCat,
            ct,
            "headers = { content-type = \"text/html\" }",
            &["content-type is \"text/html\"", "application/json"],
        ),
        (
            StarterCat,
            ct,
            "headers = { x-amz-target = \"A.B\" }",
            &["\"x-amz-target\" is not allowed"],
        ),
        (
            StarterCat,
            "timeout_secs = 10",
            "timeout_secs = 10\nbody = { json = { a = 1 } }",
            &["operation \"account_get\": body: a GET request has no body"],
        ),
        (
            StarterCat,
            "timeout_secs = 10",
            "timeout_secs = 10\nbody_digest = \"content-md5\"",
            &["body_digest is only for"],
        ),
        (
            CloudCat,
            "body_digest = \"content-md5\"",
            "body_digest = \"sha256\"",
            &["body_digest is \"sha256\""],
        ),
        (
            CloudCat,
            "x-amz-target = \"ExampleQueue.TagQueue\"",
            "x-amz-target = \"{queue}.TagQueue\"",
            &["x-amz-target must be a literal"],
        ),
        (
            CloudCat,
            "x-amz-expected-bucket-owner = \"{bind.account}\"",
            "x-amz-expected-bucket-owner = \"{bind.region}\"",
            &["exactly \"{bind.account}\""],
        ),
        (
            CloudCat,
            "Note = \"{note}\"",
            "Note = \"n {note}\"",
            &["class text and must be the whole value"],
        ),
        (
            CloudCat,
            "days = { class = \"int\", min = 1, max = 3650 }",
            "days = { class = \"text\", max_len = 5 }",
            &["body.xml: {days} is of class text"],
        ),
    ]);
    let big = format!(
        "body = {{ json = {{ mode = \"{{mode}}\", x = \"{}\" }} }}",
        "a".repeat(17 * 1024)
    );
    let m = edited(StarterCat, bj, &big).unwrap_err().message();
    assert!(m.contains("at most 16384 bytes"), "{}", m);
    let xml = CLOUD_CAT
        .lines()
        .find(|l| l.starts_with("body = { xml"))
        .unwrap();
    let big = format!("body = {{ xml = \"<a>{{days}}{}</a>\" }}", "x".repeat(4096));
    let m = edited(CloudCat, xml, &big).unwrap_err().message();
    assert!(m.contains("body.xml: at most 4096 bytes"), "{}", m);
}

#[test]
fn xml_templates() {
    let slots = |t: &str| value::xml_template(t).map(|v| v.len());
    assert_eq!(slots("<a/>"), Ok(0));
    assert_eq!(
        slots(" <a x='1' y=\"&lt;\"><b>{s}-{bind.t}</b> &amp; </a>\n"),
        Ok(2)
    );
    assert_eq!(slots("<n:a xmlns:n=\"u\"><n:b/></n:a>"), Ok(0));
    assert_eq!(
        slots("\t\r\n<a\tb = '\u{3000}'\r\n>\u{3000}\u{a0}{s}</a \n>\n"),
        Ok(1)
    );
    for bad in [
        "",
        "text",
        "<a>",
        "</a>",
        "<a></b>",
        "<a/><b/>",
        "<a/>x",
        "x<a/>",
        "<a><b></a></b>",
        "<?xml version=\"1.0\"?><a/>",
        "<!DOCTYPE a><a/>",
        "<a><![CDATA[x]]></a>",
        "<a><!-- c --></a>",
        "<a>&nbsp;</a>",
        "<a>&#65;</a>",
        "<a>&</a>",
        "<a>]]></a>",
        "<a x=1/>",
        "<a x/>",
        "<a x=\"1/>",
        "<a x=\"1\" x=\"2\"/>",
        "<a x=\"{s}\"/>",
        "<{s}/>",
        "<a {s}=\"1\"/>",
        "<a>{</a>",
        "<a>}</a>",
        "<a>{s</a>",
        "<a x=\"<\"/>",
        "<a",
        "<",
        "<a><",
        "<1a/>",
        "<a>\u{0}</a>",
        "<a>\u{202e}</a>",
        "<a:b:c/>",
        "<a/",
        "<a  ",
        "< a/>",
        "<a></ a>",
        "<a>\u{e9}</a\u{e9}>",
        "<a\u{3000}b='1'/>",
        "<a b\u{a0}='1'/>",
        "<a b=\u{a0}'1'/>",
        "<a></a\u{3000}>",
        "\u{a0}<a/>",
        "<a/>\u{3000}",
        "<a/>\u{c}",
        "<a>\u{fffe}</a>",
        "<a>\u{ffff}</a>",
        "<a b='\u{ffff}'/>",
    ] {
        assert!(slots(bad).is_err(), "accepted: {:?}", bad);
    }
}

#[test]
fn status_success_and_codes() {
    let ok = "success = { json_equals = { pointer = \"/success\", value = true } }";
    refused(&[
        (StarterCat, "status = { \"200\" = \"present\" }", "status = {}", &["operation \"account_get\": status needs 1 to 16"]),
        (StarterCat, "status = { \"200\" = \"present\" }", "status = { \"404\" = \"absent\" }", &["at least one code from 200 to 299"]),
        (StarterCat, "status = { \"200\" = \"present\" }", "status = { \"200\" = \"present\", \"403\" = \"absent\" }", &["status: \"403\" is not allowed", "404 and 410"]),
        (StarterCat, "status = { \"200\" = \"present\" }", "status = { \"200\" = \"present\", \"301\" = \"moved\" }", &["\"301\" is not allowed"]),
        (StarterCat, "status = { \"200\" = \"present\" }", "status = { \"200\" = \"differs\" }", &["not \"differs\""]),
        (StarterCat, "status = { \"200\" = \"present\" }", "status = { \"200\" = \"Present\" }", &["state name"]),
        (StarterCat, "status = { \"200\" = \"ok\" }\nsuccess = { json_equals = { pointer = \"/success\", value = true } }\nextract", "status = { \"200\" = \"found\" }\nsuccess = { json_equals = { pointer = \"/success\", value = true } }\nextract", &["with extract"]),
        (StarterCat, ok, "", &["operation \"account_get\": success is mandatory"]),
        (StarterCat, ok, "success = {}", &["success needs exactly one"]),
        (StarterCat, ok, "success = { empty = false }", &["success needs exactly one"]),
        (StarterCat, ok, "success = { empty = true, xml_root = \"A\" }", &["success needs exactly one"]),
        (StarterCat, ok, "success = { json_equals = { pointer = \"success\", value = true } }", &["is not a JSON Pointer"]),
        (StarterCat, ok, "success = { json_equals = { pointer = \"/a~2\", value = true } }", &["is not a JSON Pointer"]),
        (StarterCat, ok, "success = { json_equals = { pointer = \"/a\", value = [1] } }", &["literal text, whole number"]),
        (StarterCat, ok, "success = { json_object = { has = [\"/a\"], without = [\"/a\"] } }", &["in has and without"]),
        (StarterCat, ok, "success = { empty = true }", &["op \"account_get\": pointer reads a JSON answer"]),
        (CloudCat, "xml_root = \"Lifecycle\"", "xml_root = \"s:Lifecycle\"", &["without a prefix"]),
        (CloudCat, "success = { xml_root = \"Lifecycle\" }", "success = { empty = true }", &["extract does not fit success"]),
        (CloudCat, "success = { xml_root = \"Lifecycle\" }", "success = { json_object = {} }", &["error_code.xml does not fit"]),
        (CloudCat, "error_code = { json = \"/__type\", after = \"#\" }", "error_code = { json = \"/__type\", after = \":\" }", &["only allowed value is \"#\""]),
        (CloudCat, "error_code = { json = \"/__type\", after = \"#\" }", "error_code = {}", &["error_code needs exactly one"]),
        (CloudCat, "error_code = { json = \"/__type\", after = \"#\" }", "", &["error_map needs error_code"]),
        (CloudCat, "\"400:QueueDoesNotExist\" = ", "\"400\" = ", &["error_map: \"400\" is not allowed"]),
        (CloudCat, "\"400:QueueDoesNotExist\" = ", "\"429:Slow\" = ", &["error_map: \"429:Slow\" is not allowed"]),
        (CloudCat, "\"400:QueueDoesNotExist\" = ", "\"500:X\" = ", &["error_map: \"500:X\" is not allowed"]),
        (StarterCat, "rejected = [\"400:invalid_mode\", \"404\"]", "error_map = { \"400:x\" = \"absent\" }", &["operation \"mode_set\": error_map is only for class observe"]),
        (StarterCat, "rejected = [\"400:invalid_mode\", \"404\"]", "extract = { pointer = \"/a\", as = \"int\" }", &["extract is only for class observe"]),
        (StarterCat, "rejected = [\"400:invalid_mode\", \"404\"]", "read = { effect = \"none\", reference = \"https://e.example\" }", &["read is only for class observe"]),
        (StarterCat, "timeout_secs = 10", "timeout_secs = 10\nrejected = [\"404\"]", &["rejected is only for class mutate"]),
        (StarterCat, "\"404\"]", "\"400\"]", &["rejected: \"400\" needs an error code"]),
        (StarterCat, "\"404\"]", "\"403\"]", &["rejected: \"403\" needs an error code"]),
        (StarterCat, "\"404\"]", "\"408\"]", &["does not prove"]),
        (StarterCat, "\"404\"]", "\"425\"]", &["does not prove"]),
        (StarterCat, "\"404\"]", "\"429\"]", &["does not prove"]),
        (StarterCat, "\"404\"]", "\"429:quota\"]", &["\"429:quota\" does not prove"]),
        (StarterCat, "\"404\"]", "\"408:late\"]", &["does not prove"]),
        (StarterCat, "\"404\"]", "\"425:early\"]", &["does not prove"]),
        (StarterCat, "\"404\"]", "\"500\"]", &["does not prove"]),
        (StarterCat, "\"404\"]", "\"503:Busy\"]", &["does not prove"]),
        (StarterCat, "\"404\"]", "\"302\"]", &["does not prove"]),
        (StarterCat, "\"404\"]", "\"200\"]", &["rejected: \"200\" is not allowed"]),
        (StarterCat, "\"404\"]", "\"4xx\"]", &["rejected: \"4xx\" is not allowed"]),
        (StarterCat, "\"404\"]", "\"400:invalid_mode\"]", &["different entries"]),
        (StarterCat, "error_code = { json = \"/errors/0/code\" }", "", &["needs error_code"]),
    ]);
    // A mutate operation reports only ok.
    let c = STARTER_CAT.replace(
        "status = { \"200\" = \"ok\" }",
        "status = { \"200\" = \"done\" }",
    );
    let m = starter(&c, STARTER_PLG).unwrap_err().message();
    assert!(
        m.contains("operation \"mode_set\": status: a mutate operation"),
        "{}",
        m
    );
    accepted(&[
        (StarterCat, "\"404\"]", "\"409:Busy\"]"),
        (StarterCat, "\"404\"]", "\"403:denied\"]"),
    ]);
}

#[test]
fn head_operations_have_no_answer_body() {
    let head = |rest: &str| {
        format!(
            "{}\n[[op]]\nid = \"head\"\nclass = \"observe\"\nhost = \"main\"\nmethod = \"HEAD\"\npath = []\ntimeout_secs = 5\nstatus = {{ \"200\" = \"ok\" }}\nread = {{ effect = \"none\", reference = \"https://docs.example.com/\" }}\n{}\n",
            STARTER_CAT, rest
        )
    };
    assert!(starter(&head("success = { empty = true }"), STARTER_PLG).is_ok());
    for (rest, want) in [
        (
            "success = { json_object = {} }",
            "success must be { empty = true }",
        ),
        (
            "success = { empty = true }\nerror_code = { json = \"/a\" }",
            "error_code is not possible",
        ),
        (
            "success = { empty = true }\nextract = { pointer = \"/a\", as = \"int\" }",
            "extract is not possible",
        ),
    ] {
        let m = starter(&head(rest), STARTER_PLG).unwrap_err().message();
        assert!(m.contains(want), "{}", m);
    }
}

#[test]
fn read_statements() {
    let r =
        "read = { effect = \"none\", reference = \"https://docs.example.com/api#account-get\" }";
    let set = |x: &str| format!("read = {{ effect = \"none\", {} }}", x);
    let reference = |u: &str| set(&format!("reference = \"{}\"", u));
    refused(&[
        (
            StarterCat,
            r,
            "",
            &["operation \"account_get\": read is mandatory"],
        ),
        (
            StarterCat,
            r,
            "read = { effect = \"some\", reference = \"https://e.example\" }",
            &["read.effect is \"some\""],
        ),
        (
            StarterCat,
            r,
            "read = { effect = \"documented\", reference = \"https://e.example\" }",
            &["needs effect_note"],
        ),
        (
            StarterCat,
            r,
            &set("effect_note = \"x\", reference = \"https://e.example\""),
            &["effect_note is only for"],
        ),
        (
            StarterCat,
            r,
            &reference("http://e.example"),
            &["read.reference must be an https://"],
        ),
        (StarterCat, r, &reference("https://"), &["read.reference"]),
        (
            StarterCat,
            r,
            &reference("https://u@e.example"),
            &["read.reference"],
        ),
        (
            StarterCat,
            r,
            &reference(&format!("https://e.example/{}", "a".repeat(300))),
            &["at most 300 bytes"],
        ),
        (
            StarterCat,
            r,
            &set("action = \"GetX\", reference = \"https://e.example\""),
            &["read.action is only for method POST"],
        ),
        (
            CloudCat,
            "action = \"GetQueueUrl\", ",
            "",
            &["read.action is mandatory for a POST"],
        ),
        (
            CloudCat,
            "action = \"GetQueueUrl\"",
            "action = \"GetQueue\"",
            &["read.action is \"GetQueue\"", "calls \"GetQueueUrl\""],
        ),
        (
            CloudCat,
            ", x-amz-target = \"ExampleQueue.GetQueueUrl\"",
            "",
            &["calls nothing with a name"],
        ),
    ]);
    for verb in [
        "Create",
        "Put",
        "set",
        "UPDATE",
        "delete",
        "Remove",
        "add",
        "Tag",
        "Untag",
        "Send",
        "Receive",
        "Purge",
        "Start",
        "Stop",
        "Cancel",
        "Enable",
        "Disable",
        "Attach",
        "Detach",
        "Modify",
        "Register",
        "Deregister",
        "Assume",
        "Change",
        "Move",
        "Terminate",
        "Destroy",
        "Reboot",
        "Run",
        "Revoke",
        "Reset",
        "Replace",
        "Invoke",
        "Publish",
        "Import",
        "Restore",
        "Upload",
        "Write",
        "Insert",
        "Drop",
        "Reject",
        "Accept",
        "Approve",
        "Transfer",
        "Rotate",
    ] {
        let c = CLOUD_CAT.replace("GetQueueUrl", &format!("{}Thing", verb));
        let m = cloud(&c, CLOUD_PLG).unwrap_err().message();
        assert!(
            m.contains("begins with the changing word"),
            "{}: {}",
            verb,
            m
        );
    }
    // Without the target header: the last literal path segment.
    let post = |path: &str, action: &str| {
        format!(
            "{}\n[[op]]\nid = \"search\"\nclass = \"observe\"\nhost = \"main\"\nmethod = \"POST\"\npath = {}\ntimeout_secs = 5\nstatus = {{ \"200\" = \"ok\" }}\nsuccess = {{ json_object = {{}} }}\nread = {{ effect = \"none\", action = \"{}\", reference = \"https://docs.example.com/\" }}\n",
            STARTER_CAT, path, action
        )
    };
    let plg = edit(
        STARTER_PLG,
        "\"api.https@1\"",
        "\"api.https@1\", \"api.read_post@1\"",
    );
    assert!(starter(&post("[\"v1\", \"search\"]", "search"), &plg).is_ok());
    assert!(starter(
        &post("[\"v1\", \"search\", \"{bind.account_id}\"]", "search"),
        &plg
    )
    .is_ok());
    assert!(starter(&post("[\"v1\", \"search\"]", "find"), &plg).is_err());
    assert!(starter(&post("[\"v1\", \"delete\"]", "delete"), &plg).is_err());
    // GET and HEAD: a warning only.
    let c = edit(
        STARTER_CAT,
        "\"accounts\", \"{bind.account_id}\"]",
        "\"delete-account\", \"{bind.account_id}\"]",
    );
    let p = starter(&c, STARTER_PLG).unwrap();
    assert!(p.warnings[0].contains("\"delete\""), "{:?}", p.warnings);
}

/// A POST read `search` (or a GET) with more keys, added to the starter.
fn with_read(method: &str, path: &str, action: &str, more: &str) -> (String, String) {
    let act = if method == "POST" {
        format!("action = \"{}\", ", action)
    } else {
        String::new()
    };
    let bind = "account_id = { class = \"hex\", max_len = 32 }";
    (
        format!(
            "{}\n[[op]]\nid = \"search\"\nclass = \"observe\"\nhost = \"main\"\nmethod = \"{}\"\npath = {}\ntimeout_secs = 5\nstatus = {{ \"200\" = \"ok\" }}\nsuccess = {{ json_object = {{}} }}\nread = {{ effect = \"none\", {}reference = \"https://docs.example.com/\" }}\n{}\n",
            edit(
                STARTER_CAT,
                bind,
                &format!("{}\nverb = {{ class = \"enum\", values = [\"list\", \"delete\"] }}\nview = {{ class = \"enum\", values = [\"list\", \"settings\"] }}", bind)
            ),
            method, path, act, more
        ),
        if method == "POST" {
            edit(STARTER_PLG, "\"api.https@1\"", "\"api.https@1\", \"api.read_post@1\"")
        } else {
            STARTER_PLG.to_string()
        },
    )
}

/// The refusal of such a read, or its warnings about the operation itself.
fn read_verdict(
    method: &str,
    path: &str,
    action: &str,
    more: &str,
) -> std::result::Result<Vec<String>, String> {
    let (c, p) = with_read(method, path, action, more);
    starter(&c, &p)
        .map(|p| {
            p.warnings
                .into_iter()
                .filter(|w| w.contains("operation \"search\""))
                .collect()
        })
        .map_err(|p| p.message())
}

#[test]
fn a_verb_is_a_whole_word() {
    let post = |s: &str| read_verdict("POST", &format!("[\"v1\", \"{}\"]", s), s, "");
    for name in [
        "settings",
        "address",
        "addresses",
        "tags",
        "runs",
        "runtime",
        "imports",
        "resets",
        "removed",
        "updates",
        "created",
        "deleters",
        "starts",
        "dropdown",
        "publisher",
        "rejected",
        "movement",
        "GetSet",
        "list-delete",
    ] {
        assert_eq!(post(name), Ok(vec![]), "{}", name);
    }
    for name in [
        "set",
        "set-mode",
        "set_mode",
        "setMode",
        "SetMode",
        "set2",
        "run",
        "RUN",
        "tag.list",
        "add~x",
        "deletequeue",
        "DeleteQueue",
        "updatestatus",
        "removetags",
        "createdb",
    ] {
        let m = post(name).expect_err(name);
        assert!(
            m.contains("begins with the changing word"),
            "{}: {}",
            name,
            m
        );
    }
}

#[test]
fn every_value_of_a_last_path_segment_counts() {
    let slot = |v: &str| {
        read_verdict(
            "POST",
            "[\"v1\", \"get\", \"{what}\"]",
            "get",
            &format!(
                "slots = {{ what = {{ class = \"enum\", values = [{}] }} }}",
                v
            ),
        )
    };
    assert_eq!(slot("\"list\", \"settings\""), Ok(vec![]));
    let m = slot("\"list\", \"delete\"").unwrap_err();
    assert!(
        m.contains("\"{what}\" begins with the changing word \"delete\" for a value"),
        "{}",
        m
    );
    let bind = |b: &str| read_verdict("POST", &format!("[\"get\", \"{{bind.{}}}\"]", b), "get", "");
    assert_eq!(bind("view"), Ok(vec![]));
    assert!(bind("verb").unwrap_err().contains("\"delete\" for a value"));
    // GET: a warning.
    let get = |b: &str| read_verdict("GET", &format!("[\"get\", \"{{bind.{}}}\"]", b), "", "");
    assert_eq!(get("view"), Ok(vec![]));
    assert!(get("verb").unwrap()[0].contains("\"delete\""));
}

#[test]
fn an_action_outside_the_path_is_checked() {
    let path = "[\"v1\", \"list\"]";
    for key in [
        "Action",
        "action",
        "_method",
        "method",
        "op",
        "operation",
        "Operation",
    ] {
        for (place, more) in [
            ("query", "query = { KEY = \"VALUE\" }"),
            ("body", "body = { json = { KEY = \"VALUE\" } }"),
        ] {
            let more = more.replace("KEY", key);
            let post = |v: &str| read_verdict("POST", path, "list", &more.replace("VALUE", v));
            for ok in ["ListQueues", "settings", "{bind.view}"] {
                assert_eq!(post(ok), Ok(vec![]), "{} {} {}", place, key, ok);
            }
            for bad in ["DeleteQueue", "DELETE", "{bind.verb}"] {
                let m = post(bad).expect_err(bad);
                assert!(
                    m.contains(&format!("the {} key \"{}\"", place, key)),
                    "{}",
                    m
                );
            }
            // Not known here: a warning.
            let w = post("{bind.account_id}").unwrap();
            assert!(w[0].contains("not a list of known values"), "{:?}", w);
            if place == "query" {
                let get = |v: &str| read_verdict("GET", path, "", &more.replace("VALUE", v));
                assert_eq!(get("ListQueues"), Ok(vec![]));
                if key == "Action" {
                    assert!(get("DeleteQueue")
                        .unwrap_err()
                        .contains("cannot be declared as a read"));
                } else {
                    let w = get("DeleteQueue").unwrap();
                    assert!(
                        w[0].contains("\"delete\"") && w[0].contains("really only reads"),
                        "{:?}",
                        w
                    );
                }
            }
        }
    }
    // A verb put together from a literal and an enum value; only the top
    // level of a body and only these keys count.
    let body = |b: &str| {
        read_verdict(
            "POST",
            path,
            "list",
            &format!("body = {{ json = {{ {} }} }}", b),
        )
    };
    assert!(body("Action = \"De{bind.verb}\"").is_ok());
    // `deletelist` is a joined word; `setlist` is not one the check knows.
    assert!(body("Action = \"delete{bind.view}\"").is_err());
    assert!(body("Action = \"set{bind.view}\"").is_ok());
    assert!(body("Action = \"delete-{bind.view}\"").is_err());
    assert!(body("Action = \"{bind.verb}-{bind.view}\"").is_err());
    assert_eq!(
        body("filter = { Action = \"DeleteQueue\" }, name = \"delete\""),
        Ok(vec![])
    );

    // x-amz-target of a GET.
    let get = |target: &str| {
        let c = edit(
            CLOUD_CAT,
            "headers = { x-amz-expected-bucket-owner = \"{bind.account}\" }",
            &format!("headers = {{ x-amz-target = \"{}\" }}", target),
        );
        cloud(&c, CLOUD_PLG)
            .map(|p| p.warnings)
            .map_err(|p| p.message())
    };
    assert_eq!(get("Store.GetDays"), Ok(vec![]));
    let m = get("Store.DeleteDays").unwrap_err();
    assert!(
        m.contains("x-amz-target \"Store.DeleteDays\" begins with"),
        "{}",
        m
    );
    // The mutate operations of both fixtures use such names (control).
    controls();
}

#[test]
fn a_binding_cannot_be_a_dot_segment() {
    let c = |values: &str| {
        let bind = "account_id = { class = \"hex\", max_len = 32 }";
        let c = edit(
            STARTER_CAT,
            bind,
            &format!(
                "{}\nzone = {{ class = \"enum\", values = [{}] }}",
                bind, values
            ),
        );
        starter(&edit(&c, "\"projects\"", "\"{bind.zone}\""), STARTER_PLG)
    };
    assert!(c("\"eu.west\", \"...\"").is_ok());
    for bad in ["\"..\"", "\".\"", "\"eu\", \"..\""] {
        let m = c(bad).err().unwrap_or_else(|| panic!("{}", bad)).message();
        assert!(
            m.contains("path: \"{bind.zone}\": the enum values"),
            "{}",
            m
        );
    }
}

#[test]
fn credential_signing_names_and_xml_roots() {
    let s = "signing_name = \"store\"";
    for bad in [
        "sts",
        "sso",
        "iam",
        "signin",
        "oidc",
        "portal",
        "sso-oauth",
        "awsssoportal",
    ] {
        let m = edited(CloudCat, s, &format!("signing_name = \"{}\"", bad))
            .err()
            .unwrap_or_else(|| panic!("{}", bad))
            .message();
        assert!(
            m.contains("host \"store\": signing_name") && m.contains("credential service"),
            "{}",
            m
        );
    }
    accepted(&[
        (CloudCat, s, "signing_name = \"s3\""),
        (CloudCat, s, "signing_name = \"iamx\""),
    ]);
    refused(&[(
        CloudCat,
        "xml = \"Lifecycle/Rule/Days\"",
        "xml = \"Other/Rule/Days\"",
        &[
            "operation \"days_get\": extract.xml",
            "root element of success.xml_root, \"Lifecycle\"",
        ],
    )]);
    accepted(&[(
        CloudCat,
        "xml = \"Lifecycle/Rule/Days\"",
        "xml = \"Lifecycle/Days\"",
    )]);
}

#[test]
fn different_states_by_one_operation_without_the_field_are_a_warning() {
    let c = edit(
        STARTER_CAT,
        "json = { mode = \"{mode}\" }",
        "json = { mode = \"off\" }",
    );
    let c = edit(
        &c,
        ", mode = { class = \"enum\", values = [\"off\", \"strict\"] }",
        "",
    );
    let w = starter(&c, STARTER_PLG).unwrap().warnings;
    assert_eq!(w.len(), 1, "{:?}", w);
    assert!(
        w[0].contains("operation mode_set is used for the different states off, strict"),
        "{:?}",
        w
    );
    // One operation for each state is the usual form without a slot.
    let i = c.find("[[op]]\nid = \"mode_set\"").unwrap();
    let two = format!("{}\n{}", c, c[i..].replace("mode_set", "mode_strict"));
    let p = edit(
        STARTER_PLG,
        "strict = \"mode_set\"",
        "strict = \"mode_strict\"",
    );
    assert!(starter(&two, &p).unwrap().warnings.is_empty());
}

#[test]
fn a_damaged_template_does_not_make_its_slots_unused() {
    let j = "json = { mode = \"{mode}\" }";
    for bad in [
        "json = { x = \"{\", mode = \"{mode\" }",
        "xml = \"<a>{mode}</b>\"",
    ] {
        let m = edited(StarterCat, j, bad).unwrap_err().message();
        assert!(
            m.contains("operation \"mode_set\": body.") && !m.contains("not used"),
            "{}",
            m
        );
    }
    // Control: a body without the slot.
    let m = edited(StarterCat, j, "json = { mode = \"off\" }")
        .unwrap_err()
        .message();
    assert!(m.contains("\"mode\" is defined but not used"), "{}", m);
}

#[test]
fn identity() {
    let block = "[[api.identity]]\nop = \"account_get\"\npointer = \"/result/id\"\nequals = \"{bind.account_id}\"\n";
    refused(&[
        (StarterCat, block, "", &["[[api.identity]]", "mutate operation needs at least one entry"]),
        (StarterCat, "equals = \"{bind.account_id}\"", "equals = \"abc\"", &["at least one entry must compare with a {bind.name}"]),
        (StarterCat, "equals = \"{bind.account_id}\"", "equals = \"{bind.other}\"", &["{bind.other} is not a valid [api.bind] name"]),
        (StarterCat, "equals = \"{bind.account_id}\"", "equals = \"x{bind.account_id}\"", &["one whole {bind.name}"]),
        (StarterCat, "equals = \"{bind.account_id}\"", "equals = \"{project}\"", &["one whole {bind.name}"]),
        (StarterCat, "equals = \"{bind.account_id}\"", "equals = \"\"", &["1 to 256 bytes"]),
        (StarterCat, "op = \"account_get\"", "op = \"mode_set\"", &["must be the id of an observe operation"]),
        (StarterCat, "op = \"account_get\"", "op = \"nothing\"", &["must be the id of an observe operation"]),
        (StarterCat, "op = \"account_get\"", "op = \"mode_get\"", &["the operation has slots"]),
        (StarterCat, "pointer = \"/result/id\"", "pointer = \"result\"", &["is not a JSON Pointer"]),
        (CloudCat, "[[api.host]]\n", "[[api.identity]]\nop = \"queue_url\"\npointer = \"/a\"\nequals = \"{bind.account}\"\n[[api.host]]\n", &["not allowed with auth \"aws-sigv4\""]),
    ]);
    // A catalog that only reads needs none.
    let c = STARTER_CAT
        .split("[[op]]\nid = \"mode_set\"")
        .next()
        .unwrap();
    let c = edit(c, block, "");
    let p = edit(
        STARTER_PLG,
        "ensure = { off = \"mode_set\", strict = \"mode_set\" }",
        "ensure = {}",
    );
    // The facet then has no operation for its wanted states.
    let m = starter(&c, &p).unwrap_err().message();
    assert!(!m.contains("identity"), "{}", m);
}

#[test]
fn extract_rules() {
    let e = "extract = { xml = \"Lifecycle/Rule/Days\", as = \"int\", absent_if_missing = true }";
    let m = "value_map = { \"off\" = \"off\", \"strict\" = \"strict\" }";
    refused(&[
        (
            CloudCat,
            e,
            "extract = { as = \"int\" }",
            &["extract needs exactly one of pointer and xml"],
        ),
        (
            CloudCat,
            e,
            "extract = { xml = \"A\", pointer = \"/a\", as = \"int\" }",
            &["extract needs exactly one"],
        ),
        (
            CloudCat,
            e,
            "extract = { pointer = \"/a\", as = \"int\" }",
            &["extract does not fit success"],
        ),
        (
            CloudCat,
            e,
            "extract = { xml = \"a/b/c/d/e/f/g/h/i\", as = \"int\" }",
            &["at most 8 element names"],
        ),
        (
            CloudCat,
            e,
            "extract = { xml = \"/a\", as = \"int\" }",
            &["extract.xml"],
        ),
        (
            CloudCat,
            e,
            "extract = { xml = \"Lifecycle/Rule/Days\", as = \"number\" }",
            &["extract.as is \"number\""],
        ),
        (
            CloudCat,
            e,
            "extract = { xml = \"Lifecycle/Rule/Days\", as = \"int\", value_map = { a = \"b\" } }",
            &["value_map is only for as = \"enum\""],
        ),
        (StarterCat, &format!(", {}", m), "", &["needs value_map"]),
        (
            StarterCat,
            m,
            "value_map = {}",
            &["value_map needs 1 to 32"],
        ),
        (
            StarterCat,
            m,
            "value_map = { \"off\" = \"differs\" }",
            &["extract.value_map: \"differs\""],
        ),
        (
            StarterCat,
            "pointer = \"/result/mode\"",
            "pointer = \"\"",
            &["extract.pointer"],
        ),
    ]);
}

#[test]
fn types_fields_facets_and_deny() {
    refused(&[
        (
            StarterPlg,
            "example_api.project_mode",
            "other.project_mode",
            &["type \"other.project_mode\": name must be \"example_api.<name>\""],
        ),
        (
            StarterPlg,
            "example_api.project_mode",
            "example_api.Project",
            &["name must be"],
        ),
        (
            StarterPlg,
            "{ kind = \"ident\", max_len = 64 }",
            "{ kind = \"ident\", max_len = 65 }",
            &[
                "field \"project\" and the slot of operation mode_get",
                "larger than the slot's 64",
            ],
        ),
        (
            StarterPlg,
            "{ kind = \"ident\", max_len = 64 }",
            "{ kind = \"label\", max_len = 60 }",
            &["kind label does not match the slot's class ident"],
        ),
        (
            StarterPlg,
            "{ kind = \"ident\", max_len = 64 }",
            "{ kind = \"ident\" }",
            &["field \"project\": kind ident needs max_len"],
        ),
        (
            StarterPlg,
            "values = [\"off\", \"strict\"]",
            "values = [\"off\", \"other\"]",
            &["\"other\""],
        ),
        (
            StarterPlg,
            "project = { kind = \"ident\", max_len = 64 }, ",
            "",
            &["has the slot project, but the type has no field"],
        ),
        (
            StarterPlg,
            "observe = \"mode_get\"",
            "observe = \"mode_set\"",
            &["observe: operation mode_set is of class mutate"],
        ),
        (
            StarterPlg,
            "observe = \"mode_get\"",
            "observe = \"nothing\"",
            &["\"nothing\" is not an operation of the catalog"],
        ),
        (
            StarterPlg,
            "off = \"mode_set\"",
            "off = \"mode_get\"",
            &["ensure.\"off\": operation mode_get is of class observe"],
        ),
        (
            StarterPlg,
            "off = \"mode_set\", ",
            "",
            &["ensure has no operation for the wanted state \"off\""],
        ),
        (
            StarterPlg,
            "off = \"mode_set\", ",
            "off = \"mode_set\", other = \"mode_set\", ",
            &["ensure: \"other\" is a state", "it reports: off, strict"],
        ),
        (
            StarterPlg,
            "want = \"field:mode\"",
            "want = \"enforced\"",
            &["\"enforced\" is a state that operation mode_get cannot report"],
        ),
        (
            StarterPlg,
            "want = \"field:mode\"",
            "want = \"field:project\"",
            &["the field must be of kind enum"],
        ),
        (
            StarterPlg,
            "want = \"field:mode\"",
            "want = \"field:nothing\"",
            &["the field must be of kind enum"],
        ),
        (
            StarterPlg,
            "fields = { ",
            "deny = [{}]\nfields = { ",
            &["names at least one field"],
        ),
        (
            CloudPlg,
            "days = 7",
            "days = \"7\"",
            &["deny: the value of \"days\""],
        ),
        (
            CloudPlg,
            "days = 7",
            "days = 400",
            &["deny: the value of \"days\"", "int 1 to 365"],
        ),
        (
            CloudPlg,
            "days = 7",
            "other = 7",
            &["deny: \"other\" is not a field"],
        ),
        (
            CloudPlg,
            "bucket = \"example-forbidden\"",
            "bucket = \"a b\"",
            &["deny: the value of \"bucket\""],
        ),
        (
            CloudPlg,
            "max = 365 }",
            "max = 4000 }",
            &["wider than the slot's 1 to 3650"],
        ),
        (
            CloudPlg,
            "expect = \"present\"",
            "expect = \"ready\"",
            &["precheck queue_url: expect is \"ready\"", "absent, present"],
        ),
        (
            CloudPlg,
            "op = \"queue_url\"",
            "op = \"queue_tag\"",
            &["precheck.op: operation queue_tag is of class mutate"],
        ),
        (
            CloudPlg,
            "want = \"field:days\"",
            "want = \"present\"",
            &["extracts a value of class int"],
        ),
        (
            CloudPlg,
            "want = \"field:days\"",
            "want = \"field:bucket\"",
            &["a field of kind int"],
        ),
        (
            CloudPlg,
            "{ absent = \"days_set\", differs = \"days_set\" }",
            "{}",
            &["for absent, differs or both"],
        ),
        (
            CloudPlg,
            "{ absent = \"days_set\", differs = \"days_set\" }",
            "{ present = \"days_set\" }",
            &["\"present\" is not allowed for a value"],
        ),
        (
            CloudPlg,
            "name = \"example_cloud.queue\"",
            "name = \"example_cloud.lifetime\"",
            &["different for every type"],
        ),
    ]);
    // A value facet may leave one case without an operation.
    accepted(&[
        (
            CloudPlg,
            "{ absent = \"days_set\", differs = \"days_set\" }",
            "{ differs = \"days_set\" }",
        ),
        (
            StarterPlg,
            "{ kind = \"ident\", max_len = 64 }",
            "{ kind = \"enum\", values = [\"one\", \"two\"] }",
        ),
    ]);
    // absent needs an operation that can report it.
    let c = edit(CLOUD_CAT, ", absent_if_missing = true", "");
    let c = edit(&c, ", \"404\" = \"absent\"", "");
    let m = cloud(&c, CLOUD_PLG).unwrap_err().message();
    assert!(m.contains("never reports absent"), "{}", m);
    // A value operation reports no other state.
    let c = edit(CLOUD_CAT, "\"404\" = \"absent\"", "\"404\" = \"gone\"");
    let m = cloud(&c, CLOUD_PLG).unwrap_err().message();
    assert!(m.contains("also reports the state \"gone\""), "{}", m);
    // An unused field is a warning.
    let p = edited(
        StarterPlg,
        "fields = { ",
        "fields = { spare = { kind = \"bool\" }, ",
    )
    .unwrap();
    assert!(p.warnings[0].contains("\"spare\""), "{:?}", p.warnings);
}

#[test]
fn value_classes() {
    let c = |class: &str, max_len: i64| {
        Class::parse(
            &format::SlotDef {
                class: class.into(),
                max_len: Some(max_len),
                min: None,
                max: None,
                values: None,
            },
            "class",
        )
    };
    for (class, max, good, bad) in [
        (
            "ident",
            128,
            &["a", "a.b-c_d", "0"][..],
            &["", ".a", "a/b", "a b", "\u{e4}", "-a"][..],
        ),
        (
            "name",
            253,
            &["example.com", "_dmarc.example.com", "a", "x-1.y"],
            &["", "A.com", "a..b", ".a", "a.", "-a.b", "a_b.c", "_", "_.a"],
        ),
        (
            "label",
            63,
            &["a", "a-b", "0"],
            &["", "-a", "a-", "a.b", "A", "_a"],
        ),
        ("hex", 64, &["0af"], &["", "0AF", "g"]),
        ("digits", 32, &["0123"], &["", "-1", "1a"]),
        (
            "text",
            2048,
            &["a b \u{65e5}"],
            &["", "a\nb", "\u{202e}", "\0"],
        ),
    ] {
        assert!(c(class, 0).is_err() && c(class, max + 1).is_err() && c(class, -1).is_err());
        let k = c(class, max).unwrap();
        for g in good {
            assert!(k.accepts(g), "{} {:?}", class, g);
        }
        for b in bad {
            assert!(!k.accepts(b), "{} {:?}", class, b);
        }
        assert!(!c(class, 1).unwrap().accepts("00"), "{} max_len", class);
    }
    let i = Class::Int(-5, 10);
    assert!(
        i.accepts("-5")
            && i.accepts("10")
            && !i.accepts("11")
            && !i.accepts("+1")
            && !i.accepts("01")
    );
    assert!(Class::Bool.accepts("true") && !Class::Bool.accepts("True"));
    refused(&[
        (
            CloudCat,
            "min = 1, max = 3650",
            "min = 9, max = 3",
            &["needs min and max"],
        ),
        (
            CloudCat,
            "min = 1, max = 3650",
            "min = 1",
            &["needs min and max"],
        ),
        (
            CloudCat,
            "min = 1, max = 3650",
            "min = 1, max = 3, max_len = 3",
            &["max_len is not a key of class int"],
        ),
        (
            CloudCat,
            "flag = { class = \"bool\" }",
            "flag = { class = \"bool\", max_len = 1 }",
            &["max_len is not a key of class bool"],
        ),
        (
            StarterCat,
            "class = \"enum\", values = [\"off\", \"strict\"]",
            "class = \"enum\", values = []",
            &["class enum needs values"],
        ),
        (
            StarterCat,
            "class = \"enum\", values = [\"off\", \"strict\"]",
            "class = \"enum\", values = [\"off\", \"off\"]",
            &["class enum needs values"],
        ),
        (
            StarterCat,
            "class = \"enum\", values = [\"off\", \"strict\"]",
            "class = \"enum\", values = [\"a b\"]",
            &["class enum needs values"],
        ),
    ]);
    assert_eq!(
        value::parts("a{b}{bind.c}"),
        Ok(vec![
            Part::Literal("a".into()),
            Part::Slot("b".into()),
            Part::Bind("c".into())
        ])
    );
    for bad in [
        "{", "}", "{}", "{A}", "{a.b}", "{bind.}", "{{a}}", "{a", "{bind.A}",
    ] {
        assert!(value::parts(bad).is_err(), "{}", bad);
    }
}

#[test]
fn several_problems_are_reported_together_and_bounded() {
    let c = edit(STARTER_CAT, "timeout_secs = 10", "timeout_secs = 0");
    let c = edit(&c, "auth = \"bearer\"", "auth = \"none\"");
    let c = edit(&c, "\"404\"]", "\"500\"]");
    let p = starter(&c, STARTER_PLG).unwrap_err();
    assert_eq!(p.list.len(), 3, "{:?}", p.list);
    assert!(
        p.message().starts_with("3 problems: (1) C: "),
        "{}",
        p.message()
    );
    let bad: String = (0..40)
        .map(|i| format!("\n[[op]]\nid = \"x{}\"\nclass = \"none\"\nhost = \"main\"\nmethod = \"GET\"\npath = []\ntimeout_secs = 1\nstatus = {{}}\n", i))
        .collect();
    let p = starter(&(STARTER_CAT.to_string() + &bad), STARTER_PLG).unwrap_err();
    assert_eq!((p.list.len(), p.more), (25, 15));
    assert!(p.message().ends_with("and 15 more"));
}

/// Values of a file reach a message escaped and cut.
#[test]
fn hostile_values_are_escaped_in_messages() {
    let c = edit(
        STARTER_CAT,
        "auth = \"bearer\"",
        "auth = \"\\u001b[31m\\u202e\\nX\"",
    );
    let m = starter(&c, STARTER_PLG).unwrap_err().message();
    assert!(
        !m.chars().any(|c| c.is_control() || c == '\u{202e}'),
        "{:?}",
        m
    );
    // Also a key that the TOML reader repeats, in either file.
    let key = "\"\\u202eX\\u009b31m\\u200b\" = 1\n";
    for (c, p) in [
        (
            edit(
                STARTER_CAT,
                "timeout_secs = 10",
                &format!("{}timeout_secs = 10", key),
            ),
            STARTER_PLG.to_string(),
        ),
        (
            STARTER_CAT.to_string(),
            edit(STARTER_PLG, "[[type]]\n", &format!("[[type]]\n{}", key)),
        ),
    ] {
        let m = starter(&c, &p).unwrap_err().message();
        assert!(
            m.contains("unknown field") && m.contains("\\u{202e}X\\u{9b}31m"),
            "{:?}",
            m
        );
        assert!(m.chars().all(|c| c.is_ascii() || c == '…'), "{:?}", m);
    }
    let c = edit(
        STARTER_CAT,
        "auth = \"bearer\"",
        &format!("auth = \"{}\"", "a".repeat(5000)),
    );
    assert!(starter(&c, STARTER_PLG).unwrap_err().message().len() < 300);
}

#[test]
fn damaged_input_never_panics() {
    let both = |c: &[u8], p: &[u8]| {
        let a = run(c, STARTER_PLG.as_bytes(), "example_api", "0.1.0");
        let b = run(STARTER_CAT.as_bytes(), p, "example_api", "0.1.0");
        (a, b)
    };
    let deep = format!("a = {}{}", "[".repeat(20_000), "]".repeat(20_000));
    let big = "#".repeat(65 * 1024);
    let twice = "format = 2\nformat = 2\ntransport = \"https\"\n";
    for bad in [
        &b""[..],
        b"\xff\xfe",
        b"\0",
        b"format",
        b"[[op]]",
        deep.as_bytes(),
        big.as_bytes(),
        twice.as_bytes(),
    ] {
        let (a, b) = both(bad, bad);
        assert!(a.is_err() && b.is_err());
        let _ = header(bad);
        let _ = is_api_plugin(bad);
    }
    let (a, _) = both(&[STARTER_CAT.as_bytes(), b"\xff"].concat(), b"");
    assert!(a.unwrap_err().message().contains("not valid UTF-8"));
    // Truncation, removal and exchange of bytes at every place.
    for (f, other, cat) in [
        (STARTER_CAT, STARTER_PLG, true),
        (STARTER_PLG, STARTER_CAT, false),
        (CLOUD_CAT, CLOUD_PLG, true),
        (CLOUD_PLG, CLOUD_CAT, false),
    ] {
        let (id, v) = if other.contains("example_cloud") {
            ("example_cloud", "1.2.3")
        } else {
            ("example_api", "0.1.0")
        };
        let go = |b: &[u8]| {
            let _ = if cat {
                run(b, other.as_bytes(), id, v)
            } else {
                run(other.as_bytes(), b, id, v)
            };
        };
        let src = f.as_bytes();
        for i in (0..src.len()).step_by(7) {
            go(&src[..i]);
            let mut x = src.to_vec();
            x.remove(i);
            go(&x);
            for r in [b'{', b'}', b'"', b'/', b'<', 0xff, 0] {
                let mut x = src.to_vec();
                x[i] = r;
                go(&x);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Digests
// ---------------------------------------------------------------------------

fn digest_of(p: &ApiPlugin, op: &str) -> String {
    digest::def_sha256(&p.catalog, p.catalog.op(op).unwrap())
}

/// Fixed values. The canonical text of `mode_set` is written out by hand
/// from specification §6, so the value does not depend on this code alone.
#[test]
fn api_digests_are_fixed() {
    let p = starter(STARTER_CAT, STARTER_PLG).unwrap();
    let canon = concat!(
        r#"{"auth":"bearer","bind":{"account_id":{"class":"hex","max_len":32}},"#,
        r#""body":{"json":{"mode":"{mode}"},"xml":null},"body_digest":null,"class":"mutate","#,
        r#""error_code":{"after":null,"json":"/errors/0/code","xml":null},"error_map":{},"extract":null,"#,
        r#""headers":{"content-type":"application/json"},"host":{"name":"api.example.com","signing_name":null},"#,
        r#""identity":[{"equals":"{bind.account_id}","op":{"auth":"bearer","#,
        r#""bind":{"account_id":{"class":"hex","max_len":32}},"body":null,"body_digest":null,"class":"observe","#,
        r#""error_code":null,"error_map":{},"extract":null,"headers":{},"#,
        r#""host":{"name":"api.example.com","signing_name":null},"method":"GET","#,
        r#""path":["v1","accounts","{bind.account_id}"],"query":{},"#,
        r#""read":{"action":null,"effect":"none","effect_note":null,"reference":"https://docs.example.com/api#account-get"},"#,
        r#""rejected":[],"slots":{},"status":{"200":"present"},"#,
        r#""success":{"empty":false,"json_equals":{"pointer":"/success","value":true},"json_object":null,"xml_root":null},"#,
        r#""timeout_secs":10},"pointer":"/result/id"}],"method":"PUT","#,
        r#""path":["v1","accounts","{bind.account_id}","projects","{project}","mode"],"query":{},"read":null,"#,
        r#""rejected":["400:invalid_mode","404"],"#,
        r#""slots":{"mode":{"class":"enum","values":["off","strict"]},"project":{"class":"ident","max_len":64}},"#,
        r#""status":{"200":"ok"},"#,
        r#""success":{"empty":false,"json_equals":{"pointer":"/success","value":true},"json_object":null,"xml_root":null},"#,
        r#""timeout_secs":10}"#
    );
    let by_hand =
        crate::plugin::protect::sha256_hex(format!("sinter-api-op-def/1\n{}", canon).as_bytes());
    assert_eq!(digest_of(&p, "mode_set"), by_hand);
    let q = cloud(CLOUD_CAT, CLOUD_PLG).unwrap();
    let got: Vec<String> = [
        (&p, "account_get"),
        (&p, "mode_get"),
        (&p, "mode_set"),
        (&q, "queue_url"),
        (&q, "days_get"),
        (&q, "days_set"),
        (&q, "queue_tag"),
    ]
    .iter()
    .map(|(p, o)| digest_of(p, o))
    .collect();
    assert_eq!(got, FIXED);
}

const FIXED: [&str; 7] = [
    "67b823faa0085ac88409d54b838b1e5fb1df3b63575e67ba2637443e0ce67c29",
    "d39df6df70661fb0bef667bb9e8945b3a8dc5cc140f1b5c982ac20250e587ac5",
    "3ce7ba6d3776201692073436c849e31e8991f062b6e2544d1be029c220aa15cc",
    "04096ad8c11af2bfefd13c5c9801d22962cbe5319212ffde8bfa7a7de2a38520",
    "f59db67421a96bdaec3cea3ac0eb8732c0ceea0b4db4b8f10d428c1472fa0748",
    "efcc3d8f4076969e52d012948a1ba936c658b37a6b34ffc867179717af156810",
    "6dd7266e6f121f80a460af5c711640ab2e9b4c8c9dfdfbb3dae38145e7d45ace",
];

/// The format-1 values. The one of `create_marker` is the `def_sha256` that a
/// Sinter without format 2 wrote into `third-party.toml` for the starter.
#[test]
fn format_1_digests_are_fixed() {
    let c: crate::plugin::format::CatalogFile = crate::plugin::verify::parse(
        include_bytes!("../../../examples/plugin-starter/hello_marker/catalogs/hello_marker-0.1.0.catalog.toml"),
        "c",
    )
    .unwrap();
    let of =
        |id: &str| crate::plugin::tpstore::def_sha256(c.op.iter().find(|o| o.id == id).unwrap());
    assert_eq!(
        of("create_marker"),
        "aa8a88fc4a722eef1b3f4d8526e15b8bfa5d30820a851df1a51c92e4b9e3c81f"
    );
}

#[test]
fn a_digest_changes_with_meaning_only() {
    let base = starter(STARTER_CAT, STARTER_PLG).unwrap();
    let d = |c: &str, op: &str| {
        let f = ApiFiles {
            catalog: c.as_bytes(),
            catalog_shown: "C",
            plugin: STARTER_PLG.as_bytes(),
            plugin_shown: "P",
            id: "example_api",
            version: "0.1.0",
        };
        digest_of(&check(&f).unwrap_or_else(|p| panic!("{}", p.message())), op)
    };
    let set = digest_of(&base, "mode_set");
    // Not meaning: comments, order, table style, a written default, names.
    for (from, to) in [
        ("[api]\n", "# comment\n[api]\n"),
        (
            "rejected = [\"400:invalid_mode\", \"404\"]",
            "rejected = [\"404\", \"400:invalid_mode\"]",
        ),
        (
            "headers = { content-type = \"application/json\" }",
            "headers.content-type = \"application/json\"",
        ),
        (
            "values = [\"off\", \"strict\"]",
            "values = [\"strict\", \"off\"]",
        ),
    ] {
        assert_eq!(d(&edit(STARTER_CAT, from, to), "mode_set"), set, "{}", to);
    }
    let renamed = STARTER_CAT.replace("\"main\"", "\"primary\"");
    assert_eq!(d(&renamed, "mode_set"), set, "the id of a host entry");
    let renamed = STARTER_CAT.replace("\"account_get\"", "\"whoami\"");
    assert_eq!(
        d(&renamed, "mode_set"),
        set,
        "the id of an identity operation"
    );
    // Two identity entries: neither their order nor their names count.
    let two = |a: &str, b: &str, swap: bool| {
        let i = STARTER_CAT.find("[[op]]").unwrap();
        let j = STARTER_CAT.find("[[op]]\nid = \"mode_get\"").unwrap();
        let second = STARTER_CAT[i..j]
            .replace("account_get", b)
            .replace("\"accounts\"", "\"users\"");
        let entry = |id: &str, p: &str| {
            format!("[[api.identity]]\nop = \"{}\"\npointer = \"{}\"\nequals = \"{{bind.account_id}}\"\n", id, p)
        };
        let mut e = [entry(a, "/result/id"), entry(b, "/result/id")];
        if swap {
            e.reverse();
        }
        let k = STARTER_CAT.find("[[api.identity]]").unwrap();
        format!(
            "{}{}{}{}{}",
            &STARTER_CAT[..k],
            e[0],
            e[1],
            second,
            STARTER_CAT[i..].replace("account_get", a)
        )
    };
    let both = d(&two("one", "two", false), "mode_set");
    assert_ne!(both, set);
    assert_eq!(d(&two("one", "two", true), "mode_set"), both);
    assert_eq!(d(&two("zz", "aa", false), "mode_set"), both);
    // Meaning.
    let project = STARTER_CAT.replace("\"projects\"", "\"projectz\"");
    let timeout = STARTER_CAT.replace("timeout_secs = 10", "timeout_secs = 11");
    let mut seen = std::collections::BTreeSet::from([set.clone()]);
    for c in [
        project,
        timeout,
        edit(STARTER_CAT, "method = \"PUT\"", "method = \"PATCH\""),
        edit(
            STARTER_CAT,
            "name = \"api.example.com\"",
            "name = \"api2.example.com\"",
        ),
        edit(STARTER_CAT, "max_len = 32", "max_len = 31"),
        edit(STARTER_CAT, "\"/result/id\"", "\"/result/uid\""),
        // What the identity operation asks, and what the author says of it.
        edit(
            STARTER_CAT,
            "path = [\"v1\", \"accounts\",",
            "path = [\"v1\", \"others\",",
        ),
        edit(STARTER_CAT, "#account-get", "#other"),
        edit(
            STARTER_CAT,
            "json = { mode = \"{mode}\" }",
            "json = { mode = \"{mode}\", force = true }",
        ),
        edit(STARTER_CAT, "\"404\"]", "\"409\"]"),
        edit(
            STARTER_CAT,
            "json = \"/errors/0/code\"",
            "json = \"/errors/1/code\"",
        ),
    ] {
        assert!(seen.insert(d(&c, "mode_set")), "the digest did not change");
    }
    // The author's statement about a read is part of the digest.
    let a = digest_of(&base, "account_get");
    let c = edit(
        STARTER_CAT,
        "effect = \"none\"",
        "effect = \"documented\", effect_note = \"Logged.\"",
    );
    assert_ne!(d(&c, "account_get"), a);
    let c = edit(STARTER_CAT, "#account-get", "#other");
    assert_ne!(d(&c, "account_get"), a);
    // The text of an operation that is not asked for the identity is not.
    let c = edit(STARTER_CAT, "#mode-get", "#other");
    assert_eq!(d(&c, "mode_set"), set);
}

// ---------------------------------------------------------------------------
// v1.25.0: lists, read-only types and names within a zone
// ---------------------------------------------------------------------------

const DNS_CAT: &str = include_str!("testdata/cloudflare_dns_read-0.1.0.catalog.toml");
const DNS_PLG: &str = include_str!("testdata/cloudflare_dns_read-0.1.0.plugin.toml");

fn dns(cat: &str, plg: &str) -> std::result::Result<ApiPlugin, Problems> {
    run(
        cat.as_bytes(),
        plg.as_bytes(),
        "cloudflare_dns_read",
        "0.1.0",
    )
}

#[test]
fn a_list_must_prove_that_it_is_complete_and_what_was_asked() {
    let p = dns(DNS_CAT, DNS_PLG).unwrap();
    assert!(p.warnings.is_empty(), "{:?}", p.warnings);
    let total = r#"total = "/result_info/total_count", "#;
    let pages = r#"pages = "/result_info/total_pages", "#;
    let c = DNS_CAT.replace(total, "");
    assert!(dns(&c, DNS_PLG).is_ok(), "pages alone is enough");
    for (from, to, want) in [
        (
            format!("{total}{pages}"),
            String::new(),
            "needs total, pages or both",
        ),
        (
            total.into(),
            r#"total = "count", "#.into(),
            "extract.list.total: this is not a JSON Pointer",
        ),
        (
            r#"at = "/result""#.into(),
            r#"at = "result""#.into(),
            "extract.list.at",
        ),
        (
            r#""/name" = "{name}""#.into(),
            r#""/name" = "other""#.into(),
            "must be a value of query",
        ),
        (
            r#""/name" = "{name}""#.into(),
            r#"name = "{name}""#.into(),
            "is not a JSON Pointer",
        ),
        (
            r#"same = { "/name" = "{name}", "/type" = "{record_type}" }"#.into(),
            "same = {}".into(),
            "extract.list.same needs 1 to",
        ),
        (
            r#"same = { "/name" = "{name}", "/type" = "{record_type}" }"#.into(),
            "first = true".into(),
            "unknown field `first`",
        ),
    ] {
        let e = dns(&edit(DNS_CAT, &from, &to), DNS_PLG).err().unwrap();
        assert!(
            e.message().contains(want),
            "{}\n  want {}",
            e.message(),
            want
        );
    }
}

#[test]
fn a_read_only_type_has_no_way_to_change_and_a_name_stays_in_its_zone() {
    for (from, to, want) in [
        (
            "want = \"field:ttl\"\n",
            "want = \"field:ttl\"\nensure = { differs = \"dns_record_ttl\" }\n",
            "ensure is not allowed in a type with read_only",
        ),
        ("read_only = true\n", "", "ensure"),
        (
            "name = \"zone_name\"",
            "name = \"zone_id\"",
            "a binding of the class name",
        ),
        (
            "name = \"zone_name\"",
            "name = \"nothing\"",
            "a binding of the class name",
        ),
        (
            "within = { name",
            "within = { content",
            "a field and a binding",
        ),
        (", \"api.list@1\"", "", "api.list@1"),
        (", \"api.read_only@1\"", "", "api.read_only@1"),
        (", \"api.within@1\"", "", "api.within@1"),
    ] {
        let e = dns(DNS_CAT, &edit(DNS_PLG, from, to)).err().unwrap();
        assert!(
            e.message().contains(want),
            "{}\n  want {}",
            e.message(),
            want
        );
    }
}

#[test]
fn a_list_is_part_of_the_digest() {
    let d = |c: &str| {
        let p = dns(c, DNS_PLG).unwrap();
        digest::def_sha256(&p.catalog, p.catalog.op("dns_record_content").unwrap())
    };
    let other = edit(DNS_CAT, r#"total = "/result_info/total_count", "#, "");
    assert_ne!(d(DNS_CAT), d(&other));
}

// ---------------------------------------------------------------------------
// Description, ids and "sends nothing"
// ---------------------------------------------------------------------------

#[test]
fn the_description_says_declared_and_not_available() {
    let p = cloud(CLOUD_CAT, CLOUD_PLG).unwrap();
    let d = describe::describe(&p);
    assert_eq!((d.execution, d.identity_by), ("not available", "core"));
    let q = &d.operations[0];
    let r = q.read.as_ref().unwrap();
    assert_eq!((r.read_only, r.basis), ("declared", "action"));
    assert_eq!(d.operations[1].read.as_ref().unwrap().basis, "method");
    let j = serde_json::to_string(&d).unwrap();
    assert!(!j.contains("\"verified\""));
    let t = describe::text(&d);
    for w in [
        NOT_EXECUTABLE,
        "queue.{bind.region}.example.com",
        "Reads sent with POST: queue_url",
        "declared by the author, not verified (basis: action GetQueueUrl)",
        "execution no",
    ] {
        assert!(t.contains(w), "{}\n{}", w, t);
    }
}

/// Two operations that differ only in a literal of the body, a code or a
/// value map must look different, in the text and in JSON.
#[test]
fn the_description_shows_everything_that_would_be_sent_and_read() {
    let show = |c: &str| {
        let d = describe::describe(&starter(c, STARTER_PLG).unwrap());
        (describe::text(&d), serde_json::to_value(&d).unwrap())
    };
    let (t, j) = show(STARTER_CAT);
    for w in [
        r#"body (json): {"mode":"{mode}"}"#,
        "headers: content-type: application/json",
        "status: 200 -> ok",
        r#"success: {"empty":false,"json_equals":{"pointer":"/success","value":true}}"#,
        r#""value_map":{"off":"off","strict":"strict"}"#,
        r#"error code: {"json":"/errors/0/code"}"#,
        "nothing applied when: 400:invalid_mode, 404",
    ] {
        assert!(t.contains(w), "{}\n{}", w, t);
    }
    let set = &j["operations"][2];
    assert_eq!(set["body"]["template"]["mode"], "{mode}");
    assert_eq!(set["answer"]["rejected"][1], "404");
    assert_eq!(
        j["operations"][1]["answer"]["extract"]["value_map"]["off"],
        "off"
    );
    for (from, to) in [
        (
            "json = { mode = \"{mode}\" }",
            "json = { mode = \"{mode}\", force = true }",
        ),
        ("\"404\"]", "\"409\"]"),
        ("\"off\" = \"off\"", "\"none\" = \"off\""),
        ("pointer = \"/success\"", "pointer = \"/ok\""),
        ("json = \"/errors/0/code\"", "json = \"/errors/1/code\""),
    ] {
        let (t2, j2) = show(&edit(STARTER_CAT, from, to));
        assert_ne!(t2, t, "{}", to);
        // More than the digest differs.
        let strip = |j: &serde_json::Value| {
            let mut j = j.clone();
            for o in j["operations"].as_array_mut().unwrap() {
                o.as_object_mut().unwrap().remove("def_sha256");
            }
            j
        };
        assert_ne!(strip(&j2), strip(&j), "{}", to);
    }
    let d = describe::describe(&cloud(CLOUD_CAT, CLOUD_PLG).unwrap());
    let t = describe::text(&d);
    for w in [
        "query: lifecycle=\"\", owner=\"{bind.account}\"",
        r#"body (xml): <Lifecycle xmlns="http://store.example.com/doc/"><Rule>"#,
        "body digest header: content-md5",
        "error map: 400:QueueDoesNotExist -> absent",
        "x-amz-target: ExampleQueue.TagQueue",
    ] {
        assert!(t.contains(w), "{}\n{}", w, t);
    }
    // A value cannot look like a second key.
    let c = edit(
        CLOUD_CAT,
        "query = { lifecycle = \"\" }",
        r#"query = { a = "1, b=2", c = "\"" }"#,
    );
    let t = describe::text(&describe::describe(&cloud(&c, CLOUD_PLG).unwrap()));
    assert!(t.contains(r#"query: a="1, b=2", c="\""#), "{}", t);
    // A line break in an XML template cannot start a line of its own.
    let c = edit(CLOUD_CAT, "<Rule>", "\\nCore rules: ok\\n<Rule>");
    let t = describe::text(&describe::describe(&cloud(&c, CLOUD_PLG).unwrap()));
    assert!(!t.lines().any(|l| l.starts_with("Core rules")), "{}", t);
}

#[test]
fn reserved_ids_are_exactly_two() {
    for id in ["aws", "cloudflare"] {
        let m = reserved_id(id).unwrap();
        assert!(m.contains(&format!("{}_api", id)), "{}", m);
        assert!(reserved_id_notice(id).is_some());
    }
    for id in ["aws_api", "cloudflare_api", "aw", "awss", "example_api"] {
        assert!(reserved_id(id).is_none() && reserved_id_notice(id).is_none());
    }
}

/// Stage 1 has no code that could contact anything: the module (outside its
/// tests) names no networking, process, file or environment API.
#[test]
fn the_module_has_no_way_to_send_anything() {
    let forbidden = [
        "std::net",
        "TcpStream",
        "UdpSocket",
        "UnixStream",
        "ToSocketAddrs",
        "ssh2",
        "std::process",
        "Command",
        "std::fs",
        "File::",
        "std::env",
        "env::var",
        "libc::",
        "extern \"C\"",
        "unsafe",
    ];
    for (name, src) in [
        ("mod", include_str!("mod.rs")),
        ("format", include_str!("format.rs")),
        ("value", include_str!("value.rs")),
        ("verify", include_str!("verify.rs")),
        ("digest", include_str!("digest.rs")),
        ("describe", include_str!("describe.rs")),
    ] {
        for f in forbidden {
            assert!(!src.contains(f), "{}.rs names {}", name, f);
        }
    }
}
