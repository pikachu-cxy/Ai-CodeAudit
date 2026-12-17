UPDATE findings SET tool = 'llm'
WHERE tool = 'deep_audit'
AND JSON_UNQUOTE(JSON_EXTRACT(CASE WHEN JSON_VALID(metadata_json) THEN metadata_json ELSE '{}' END, '$.source')) = 'skill_audit';
