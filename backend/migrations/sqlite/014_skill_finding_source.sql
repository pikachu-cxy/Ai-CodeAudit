UPDATE findings SET tool = 'llm'
WHERE tool = 'deep_audit'
AND json_extract(CASE WHEN json_valid(metadata_json) THEN metadata_json ELSE '{}' END, '$.source') = 'skill_audit';
