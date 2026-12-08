"""Initial SQLite schema, frozen at Phase 1.

Revision ID: 0001
Revises:
"""
from alembic import op
revision='0001'
down_revision=None
branch_labels=None
depends_on=None

SCHEMA = ['CREATE TABLE users (\n'
 '\tid VARCHAR(36) NOT NULL, \n'
 '\temail VARCHAR(255) NOT NULL, \n'
 '\tpassword_hash VARCHAR(255) NOT NULL, \n'
 '\trole VARCHAR(20) NOT NULL, \n'
 '\ttoken_version INTEGER NOT NULL, \n'
 '\tcreated_at DATETIME NOT NULL, \n'
 '\tPRIMARY KEY (id)\n'
 ')',
 'CREATE UNIQUE INDEX ix_users_email ON users (email)',
 'CREATE TABLE projects (\n'
 '\tid VARCHAR(36) NOT NULL, \n'
 '\towner_id VARCHAR(36) NOT NULL, \n'
 '\tname VARCHAR(120) NOT NULL, \n'
 '\tdescription TEXT NOT NULL, \n'
 '\tcreated_at DATETIME NOT NULL, \n'
 '\tPRIMARY KEY (id)\n'
 ')',
 'CREATE INDEX ix_projects_owner_id ON projects (owner_id)',
 'CREATE TABLE targets (\n'
 '\tid VARCHAR(36) NOT NULL, \n'
 '\tproject_id VARCHAR(36) NOT NULL, \n'
 '\turl VARCHAR(2048) NOT NULL, \n'
 '\tpermitted_hosts JSON NOT NULL, \n'
 '\tpermitted_ports JSON NOT NULL, \n'
 '\tpermitted_paths JSON NOT NULL, \n'
 '\tauthorization_acknowledged BOOLEAN NOT NULL, \n'
 '\tcreated_at DATETIME NOT NULL, \n'
 '\tPRIMARY KEY (id)\n'
 ')',
 'CREATE INDEX ix_targets_project_id ON targets (project_id)',
 'CREATE TABLE scan_jobs (\n'
 '\tid VARCHAR(36) NOT NULL, \n'
 '\ttarget_id VARCHAR(36) NOT NULL, \n'
 '\tcreated_by VARCHAR(36) NOT NULL, \n'
 '\tstatus VARCHAR(20) NOT NULL, \n'
 '\tprogress INTEGER NOT NULL, \n'
 '\tlogs JSON NOT NULL, \n'
 '\tcreated_at DATETIME NOT NULL, \n'
 '\tstarted_at DATETIME, \n'
 '\tfinished_at DATETIME, \n'
 '\tresult JSON, \n'
 '\tPRIMARY KEY (id)\n'
 ')',
 'CREATE INDEX ix_scan_jobs_status ON scan_jobs (status)',
 'CREATE INDEX ix_scan_jobs_created_by ON scan_jobs (created_by)',
 'CREATE INDEX ix_scan_jobs_target_id ON scan_jobs (target_id)',
 'CREATE TABLE discovered_endpoints (\n'
 '\tid VARCHAR(36) NOT NULL, \n'
 '\tscan_id VARCHAR(36) NOT NULL, \n'
 '\turl VARCHAR(2048) NOT NULL, \n'
 '\tmethod VARCHAR(12) NOT NULL, \n'
 '\tstatus_code INTEGER, \n'
 '\tcreated_at DATETIME NOT NULL, \n'
 '\tPRIMARY KEY (id)\n'
 ')',
 'CREATE INDEX ix_discovered_endpoints_scan_id ON discovered_endpoints (scan_id)',
 'CREATE TABLE discovered_services (\n'
 '\tid VARCHAR(36) NOT NULL, \n'
 '\tscan_id VARCHAR(36) NOT NULL, \n'
 '\thost VARCHAR(255) NOT NULL, \n'
 '\tport INTEGER NOT NULL, \n'
 '\tprotocol VARCHAR(20) NOT NULL, \n'
 '\tcreated_at DATETIME NOT NULL, \n'
 '\tPRIMARY KEY (id)\n'
 ')',
 'CREATE INDEX ix_discovered_services_scan_id ON discovered_services (scan_id)',
 'CREATE TABLE findings (\n'
 '\tid VARCHAR(36) NOT NULL, \n'
 '\tscan_id VARCHAR(36) NOT NULL, \n'
 '\ttitle VARCHAR(255) NOT NULL, \n'
 '\tseverity VARCHAR(20) NOT NULL, \n'
 '\tdescription TEXT NOT NULL, \n'
 '\tcreated_at DATETIME NOT NULL, \n'
 '\tPRIMARY KEY (id)\n'
 ')',
 'CREATE INDEX ix_findings_scan_id ON findings (scan_id)',
 'CREATE TABLE scan_evidence (\n'
 '\tid VARCHAR(36) NOT NULL, \n'
 '\tscan_id VARCHAR(36) NOT NULL, \n'
 '\tfinding_id VARCHAR(36), \n'
 '\tkind VARCHAR(50) NOT NULL, \n'
 '\tdata JSON NOT NULL, \n'
 '\tcreated_at DATETIME NOT NULL, \n'
 '\tPRIMARY KEY (id)\n'
 ')',
 'CREATE INDEX ix_scan_evidence_scan_id ON scan_evidence (scan_id)',
 'CREATE TABLE audit_logs (\n'
 '\tid VARCHAR(36) NOT NULL, \n'
 '\tactor_id VARCHAR(36), \n'
 '\taction VARCHAR(80) NOT NULL, \n'
 '\tresource_id VARCHAR(36), \n'
 '\tcreated_at DATETIME NOT NULL, \n'
 '\tPRIMARY KEY (id)\n'
 ')',
 'CREATE INDEX ix_audit_logs_actor_id ON audit_logs (actor_id)',
 'CREATE TABLE generated_reports (\n'
 '\tid VARCHAR(36) NOT NULL, \n'
 '\tscan_id VARCHAR(36) NOT NULL, \n'
 '\tformat VARCHAR(20) NOT NULL, \n'
 '\tcontent TEXT NOT NULL, \n'
 '\tcreated_at DATETIME NOT NULL, \n'
 '\tPRIMARY KEY (id)\n'
 ')',
 'CREATE INDEX ix_generated_reports_scan_id ON generated_reports (scan_id)']
TABLES = ['users',
 'projects',
 'targets',
 'scan_jobs',
 'discovered_endpoints',
 'discovered_services',
 'findings',
 'scan_evidence',
 'audit_logs',
 'generated_reports']

def upgrade():
    for statement in SCHEMA: op.execute(statement)

def downgrade():
    for table in reversed(TABLES): op.execute(f'DROP TABLE {table}')
