"""Profile, archival, and persistent PDF report metadata.

Revision ID: 0005
Revises: 0004
"""
from alembic import op
import sqlalchemy as sa
revision='0005'
down_revision='0004'
branch_labels=None
depends_on=None

def upgrade():
    op.add_column('users',sa.Column('display_name',sa.String(120),nullable=True))
    op.add_column('projects',sa.Column('archived_at',sa.DateTime(timezone=True),nullable=True))
    op.add_column('targets',sa.Column('archived_at',sa.DateTime(timezone=True),nullable=True))
    with op.batch_alter_table('generated_reports') as batch:
        batch.alter_column('scan_id',existing_type=sa.String(36),nullable=True)
        batch.add_column(sa.Column('project_id',sa.String(36),nullable=True))
        batch.add_column(sa.Column('generated_by',sa.String(36),nullable=True))
        batch.add_column(sa.Column('title',sa.String(180),nullable=True))
        batch.add_column(sa.Column('filters',sa.JSON(),nullable=True))
        batch.add_column(sa.Column('summary',sa.JSON(),nullable=True))
        batch.create_foreign_key('fk_reports_project_id_projects','projects',['project_id'],['id'])
        batch.create_foreign_key('fk_reports_generated_by_users','users',['generated_by'],['id'])
        batch.create_index('ix_generated_reports_project_id',['project_id'])

def downgrade():
    with op.batch_alter_table('generated_reports') as batch:
        batch.drop_index('ix_generated_reports_project_id')
        batch.drop_constraint('fk_reports_generated_by_users',type_='foreignkey')
        batch.drop_constraint('fk_reports_project_id_projects',type_='foreignkey')
        for name in ('summary','filters','title','generated_by','project_id'): batch.drop_column(name)
        batch.alter_column('scan_id',existing_type=sa.String(36),nullable=False)
    op.drop_column('targets','archived_at')
    op.drop_column('projects','archived_at')
    op.drop_column('users','display_name')
