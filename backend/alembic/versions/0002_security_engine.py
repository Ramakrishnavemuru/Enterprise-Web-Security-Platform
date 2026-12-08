"""Phase 2 scanner configuration and normalized findings.

Revision ID: 0002
Revises: 0001
"""
from alembic import op
import sqlalchemy as sa
revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None

def upgrade():
    op.add_column('scan_jobs', sa.Column('config', sa.JSON(), nullable=True))
    op.add_column('discovered_endpoints', sa.Column('query_parameters', sa.JSON(), nullable=True))
    op.add_column('discovered_endpoints', sa.Column('source', sa.String(30), nullable=True))
    for name, typ in [('service_name',sa.String(120)),('product',sa.String(255)),('version',sa.String(120))]:
        op.add_column('discovered_services',sa.Column(name,typ,nullable=True))
    columns = [
        ('project_id',sa.String(36)),('target_id',sa.String(36)),('endpoint_url',sa.String(2048)),
        ('confidence',sa.String(20)),('cwe',sa.String(30)),('owasp',sa.String(120)),
        ('impact',sa.Text()),('remediation',sa.Text()),('detection_source',sa.String(50)),
        ('verification_status',sa.String(20)),('finding_status',sa.String(30)),
        ('fingerprint',sa.String(64)),('priority',sa.Integer()),
        ('first_discovered',sa.DateTime(timezone=True)),('last_observed',sa.DateTime(timezone=True))]
    for name, typ in columns: op.add_column('findings',sa.Column(name,typ,nullable=True))
    for name in ('project_id','target_id','fingerprint'): op.create_index(f'ix_findings_{name}','findings',[name])
    op.create_table('openapi_specs',
        sa.Column('id',sa.String(36),primary_key=True),
        sa.Column('target_id',sa.String(36),sa.ForeignKey('targets.id'),nullable=False),
        sa.Column('specification',sa.JSON(),nullable=False),
        sa.Column('imported_at',sa.DateTime(timezone=True),nullable=False),
        sa.UniqueConstraint('target_id'))
    op.create_index('ix_openapi_specs_target_id','openapi_specs',['target_id'],unique=True)
    op.create_table('finding_history',
        sa.Column('id',sa.String(36),primary_key=True),
        sa.Column('finding_id',sa.String(36),sa.ForeignKey('findings.id'),nullable=False),
        sa.Column('actor_id',sa.String(36),sa.ForeignKey('users.id')),
        sa.Column('action',sa.String(50),nullable=False),
        sa.Column('old_status',sa.String(30)),sa.Column('new_status',sa.String(30)),
        sa.Column('note',sa.Text()),sa.Column('created_at',sa.DateTime(timezone=True),nullable=False))
    op.create_index('ix_finding_history_finding_id','finding_history',['finding_id'])

def downgrade():
    op.drop_index('ix_finding_history_finding_id',table_name='finding_history')
    op.drop_table('finding_history')
    op.drop_index('ix_openapi_specs_target_id',table_name='openapi_specs')
    op.drop_table('openapi_specs')
    for name in ('project_id','target_id','fingerprint'): op.drop_index(f'ix_findings_{name}',table_name='findings')
    for name in ('project_id','target_id','endpoint_url','confidence','cwe','owasp','impact','remediation','detection_source','verification_status','finding_status','fingerprint','priority','first_discovered','last_observed'):
        op.drop_column('findings',name)
    for name in ('service_name','product','version'): op.drop_column('discovered_services',name)
    for name in ('query_parameters','source'): op.drop_column('discovered_endpoints',name)
    op.drop_column('scan_jobs','config')
