package pipeline

import (
	"strings"
	"testing"
)

func TestParseRawAlertsMultiFormatAndHAProxy(t *testing.T) {
	// 1. OpenSearch hits.hits with HAProxy IPv4 and bracketed IPv6 + duplicate _id
	osPayload := `{
		"hits": {
			"hits": [
				{
					"_id": "h1",
					"_source": {
						"timestamp": "2026-12-09T10:00:00+07:00",
						"agent": {"name": "web-prod-01", "ip": "10.10.1.5"},
						"rule": {"id": "31104", "level": 12, "description": "SQL injection attempt"},
						"full_log": "Dec 9 10:00:00 lb haproxy[1234]: 185.220.101.42:51234 [09/Dec/2026:10:00:00.123] https~ backend/srv 0/0/1/2/3 403 512 - - ---- 1/1/0/0/0 0/0 \"GET /api/v2/auth?id=1%20UNION%20SELECT HTTP/1.1\" \"sqlmap/1.8\""
					}
				},
				{
					"_id": "h1",
					"_source": {
						"timestamp": "2026-12-09T10:00:00+07:00",
						"agent": {"name": "web-prod-01"},
						"rule": {"id": "31104", "level": 12, "description": "SQL injection attempt"},
						"full_log": "duplicate"
					}
				},
				{
					"_id": "h2",
					"_source": {
						"timestamp": "2026-12-09T10:00:05+07:00",
						"agent": {"name": "web-prod-01"},
						"rule": {"id": "31104", "level": 12, "description": "SQL injection attempt"},
						"full_log": "Dec 9 10:00:05 lb haproxy[1234]: [2001:db8:85a3::8a2e]:44321 [09/Dec/2026:10:00:05.100] https~ backend/srv 0/0/1/2/3 403 512 - - ---- 1/1/0/0/0 0/0 \"POST /login HTTP/1.1\""
					}
				}
			]
		}
	}`

	res, err := ParseRawAlerts(osPayload)
	if err != nil {
		t.Fatalf("ParseRawAlerts failed: %v", err)
	}
	if res.TotalInput != 3 || res.UniqueCount != 2 || res.DuplicateDropped != 1 {
		t.Fatalf("unexpected dedup counts: total=%d unique=%d dropped=%d", res.TotalInput, res.UniqueCount, res.DuplicateDropped)
	}
	if res.Alerts[0].SrcIP != "185.220.101.42" || res.Alerts[0].SrcPort != "51234" {
		t.Fatalf("unexpected HAProxy IPv4 extraction: %+v", res.Alerts[0])
	}
	if res.Alerts[1].SrcIP != "2001:db8:85a3::8a2e" || res.Alerts[1].SrcPort != "44321" {
		t.Fatalf("unexpected HAProxy IPv6 extraction: %+v", res.Alerts[1])
	}
	if res.Alerts[0].Endpoint != "/api/v2/auth?id=1%20UNION%20SELECT" {
		t.Fatalf("unexpected endpoint: %q", res.Alerts[0].Endpoint)
	}

	// 2. NDJSON Rule 31162 with Dart/3.11 User-Agent
	ndjson := "{\"_id\":\"r1\",\"rule\":{\"id\":\"31162\",\"level\":7,\"description\":\"Web server 500 error code\"},\"agent\":{\"name\":\"app-srv\"},\"data\":{\"srcip\":\"103.145.22.18\"},\"full_log\":\"103.145.22.18 - - [09/Dec/2026] \\\"GET /korti/validasi HTTP/1.1\\\" 500 214 \\\"-\\\" \\\"Dart/3.11 (dart:io)\\\"\"}\n" +
		"{\"_id\":\"r2\",\"rule\":{\"id\":\"23504\",\"level\":10,\"description\":\"CVE-2024-23897 detected\"},\"agent\":{\"name\":\"jenkins-01\"}}"
	res2, err := ParseRawAlerts(ndjson)
	if err != nil {
		t.Fatalf("NDJSON parse failed: %v", err)
	}
	if res2.UniqueCount != 2 {
		t.Fatalf("expected 2 NDJSON alerts, got %d", res2.UniqueCount)
	}
	if res2.Alerts[0].UserAgent != "Dart/3.11 (dart:io)" || res2.Alerts[0].HTTPStatus != 500 {
		t.Fatalf("unexpected Rule 31162 UA/status: ua=%q status=%d", res2.Alerts[0].UserAgent, res2.Alerts[0].HTTPStatus)
	}
	if len(res2.CVEs) != 1 || res2.CVEs[0] != "CVE-2024-23897" {
		t.Fatalf("expected CVE-2024-23897, got %v", res2.CVEs)
	}
	if len(res.Payloads) == 0 {
		t.Fatalf("expected SQLi query payload extracted in res.Payloads")
	}
	if len(res2.Payloads) != 0 {
		t.Fatalf("expected no attack payload for plain HTTP 500 log, got %v", res2.Payloads)
	}
}

func TestParseRawAlertsUnescapedControlCharsInStrings(t *testing.T) {
	// 1. Pretty-printed OpenSearch hits.hits JSON with raw \n, \r, \t, and \x00 inside string literals
	rawOS := "{\n" +
		"  \"hits\": {\n" +
		"    \"total\": { \"value\": 2, \"relation\": \"eq\" },\n" +
		"    \"hits\": [\n" +
		"      {\n" +
		"        \"_id\": \"ctrl-1\",\n" +
		"        \"_source\": {\n" +
		"          \"timestamp\": \"2026-12-29T01:00:00Z\",\n" +
		"          \"agent\": { \"name\": \"web-01.example.test\", \"ip\": \"192.0.2.10\" },\n" +
		"          \"rule\": { \"id\": \"31104\", \"level\": 10, \"description\": \"Path traversal probe\" },\n" +
		"          \"data\": { \"srcip\": \"198.51.100.42\" },\n" +
		"          \"full_log\": \"198.51.100.42 - - [29/Dec/2026:08:00:00 +0700] \\\"GET /@fs/etc/passwd?import&raw\n HTTP/1.1\\\" 404 123 \\\"-\\\" \\\"scanner/1.0\\\"\",\n" +
		"          \"previous_output\": \"line1\r\nline2\tcol\x00end\"\n" +
		"        }\n" +
		"      },\n" +
		"      {\n" +
		"        \"_id\": \"ctrl-2\",\n" +
		"        \"_source\": {\n" +
		"          \"timestamp\": \"2026-12-29T01:00:05Z\",\n" +
		"          \"agent\": { \"name\": \"web-01.example.test\", \"ip\": \"192.0.2.10\" },\n" +
		"          \"rule\": { \"id\": \"31104\", \"level\": 7, \"description\": \"Web probe\" },\n" +
		"          \"full_log\": \"198.51.100.42 - - [29/Dec/2026:08:00:05 +0700] \\\"GET /robots.txt HTTP/1.1\\\" 200 45 \\\"-\\\" \\\"scanner/1.0\\\"\"\n" +
		"        }\n" +
		"      }\n" +
		"    ]\n" +
		"  }\n" +
		"}"

	res, err := ParseRawAlerts(rawOS)
	if err != nil {
		t.Fatalf("expected OpenSearch payload with raw control chars to parse, got: %v", err)
	}
	if res.TotalInput != 2 || res.UniqueCount != 2 || res.ReportedTotalHits != 2 {
		t.Fatalf("unexpected counts: total=%d unique=%d reported=%d", res.TotalInput, res.UniqueCount, res.ReportedTotalHits)
	}
	if res.Alerts[0].SrcIP != "198.51.100.42" {
		t.Fatalf("expected SrcIP 198.51.100.42, got %q", res.Alerts[0].SrcIP)
	}
	if !strings.Contains(res.Alerts[0].FullLog, "/@fs/etc/passwd?import&raw") {
		t.Fatalf("expected endpoint preserved in FullLog, got %q", res.Alerts[0].FullLog)
	}
	if !strings.Contains(res.Alerts[0].PreviousOutput, "line1\r\nline2\tcol\x00end") {
		t.Fatalf("expected escaped control chars decoded back in PreviousOutput, got %q", res.Alerts[0].PreviousOutput)
	}

	// 2. Leading UTF-8 BOM
	bomPayload := "\ufeff" + `{"_id":"bom-1","agent":{"name":"web-01.example.test"},"rule":{"id":"31100","level":5,"description":"BOM test"}}`
	resBOM, err := ParseRawAlerts(bomPayload)
	if err != nil || resBOM.UniqueCount != 1 {
		t.Fatalf("expected BOM payload to parse 1 alert, got unique=%d err=%v", resBOM.UniqueCount, err)
	}

	// 3. Multi-object NDJSON with unescaped tab inside a string
	ndjsonCtrl := "{\"_id\":\"n1\",\"rule\":{\"id\":\"31100\",\"level\":5,\"description\":\"tab\ttest\"},\"agent\":{\"name\":\"web-01.example.test\"}}\n" +
		"{\"_id\":\"n2\",\"rule\":{\"id\":\"31101\",\"level\":6,\"description\":\"second\tline\"},\"agent\":{\"name\":\"web-01.example.test\"}}"
	resND, err := ParseRawAlerts(ndjsonCtrl)
	if err != nil || resND.UniqueCount != 2 {
		t.Fatalf("expected NDJSON with raw tab to parse 2 alerts, got unique=%d err=%v", resND.UniqueCount, err)
	}

	// 4. Truly malformed / truncated JSON must still return invalid alert JSON payload error
	if _, err := ParseRawAlerts("{\n  \"hits\": { \"broken\": "); err == nil || !strings.Contains(err.Error(), "invalid alert JSON payload") {
		t.Fatalf("expected invalid alert JSON payload error for truncated JSON, got %v", err)
	}
}
