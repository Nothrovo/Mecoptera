-- 008_poc_workspace.sql
-- Add isolated 'poc' workspace alongside 'asoc' and 'soc' with separate tenants, counters,
-- DFIR-IRIS endpoint/API key, Drive fallback folders, and Google Sheets configuration.

INSERT INTO workspace_profiles (
    workspace,
    display_name,
    case_id_mode,
    has_repeating,
    header_template_key,
    tenants_json,
    delivery_defaults_json,
    sheet_config_json
)
VALUES (
    'poc',
    'POC (Proof of Concept)',
    'auto_iris',
    TRUE,
    'header_asoc',
    '[]'::jsonb,
    '{"createIrisCase":true,"updateIrisSummary":true,"requireApproval":true,"sendEmailPdf":true,"uploadGdoc":true,"uploadRawAlert":true,"appendSheet":true,"notifyTelegram":true}'::jsonb,
    '{"spreadsheetId":"","sheetName":"MTTD","columns":["Tanggal","Wazuh log _id atau elastic id","Tenant","Timestamp Wazuh (Afif)","Timestamp Detected (Ticket Maker)","IRIS ID","IRIS Closed","MTTD","MTTR"]}'::jsonb
)
ON CONFLICT (workspace) DO NOTHING;

INSERT INTO workspace_counters (workspace, tickets_by_tenant, tenants)
VALUES ('poc', '{}'::jsonb, '[]'::jsonb)
ON CONFLICT (workspace) DO NOTHING;

UPDATE pipeline_configs
SET value_json = value_json
    || jsonb_build_object(
        'pocIrisBaseUrl', COALESCE(value_json->>'pocIrisBaseUrl', ''),
        'pocIrisVerifyTls', COALESCE((value_json->'pocIrisVerifyTls'), COALESCE(value_json->'irisVerifyTls', 'true'::jsonb))
    ),
    updated_at = NOW()
WHERE key = 'runtime';
