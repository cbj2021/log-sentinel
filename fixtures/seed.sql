BEGIN;
DELETE FROM clusters; DELETE FROM alerts;
DELETE FROM log_lines; DELETE FROM rules; DELETE FROM sources;
INSERT INTO sources(id,name,format,path) VALUES (1,'app','json',NULL), (2,'syslog','syslog',NULL), (3,'firewall','cef',NULL);
INSERT INTO rules(id,name,source_id,severity,field,operator,value,description) VALUES (1,'error-level',  1,'critical','level',  'eq',      'error',                    'JSON error level'), (2,'sql-injection',1,'critical','message','regex',   '(union|select|drop)',      'SQL injection attempt'), (3,'high-latency', 1,'warning', 'latency','gt',      '500',                      'Response latency > 500ms'), (4,'ssh-fail',     2,'warning',  NULL,    'regex',   'Failed password',          'SSH auth failure'), (5,'ssh-root',     2,'critical', NULL,    'contains','root',                     'Root login attempt'), (6,'cef-high-sev', 3,'critical','severity','gt',     '7',                        'High severity CEF event');
COMMIT;
