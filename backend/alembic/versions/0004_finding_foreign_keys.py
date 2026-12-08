"""Enforce normalized finding ownership references in SQLite.

Revision ID: 0004
Revises: 0003
"""
from alembic import op
revision='0004'
down_revision='0003'
branch_labels=None
depends_on=None

def upgrade():
    with op.batch_alter_table('findings') as batch:
        batch.create_foreign_key('fk_findings_project_id_projects','projects',['project_id'],['id'])
        batch.create_foreign_key('fk_findings_target_id_targets','targets',['target_id'],['id'])

def downgrade():
    with op.batch_alter_table('findings') as batch:
        batch.drop_constraint('fk_findings_target_id_targets',type_='foreignkey')
        batch.drop_constraint('fk_findings_project_id_projects',type_='foreignkey')
