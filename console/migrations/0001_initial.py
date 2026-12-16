# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

from django.db import migrations, models


class Migration(migrations.Migration):

    initial = True

    dependencies = []

    operations = [
        migrations.CreateModel(
            name='Console',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
            ],
            options={
                'verbose_name': 'ARTEX console',
                'permissions': [
                    ('manage_tasks', 'Can change ARTEX tasks, goals, constraints, scope rules, templates and categories'),
                    ('use_chat', 'Can talk to ARTEX agents and send messages to workers'),
                    ('manage_intercept', 'Can change ARTEX approval rules, decide in bulk and set the asset blocklist'),
                    ('manage_traffic', 'Can delete captured traffic, import HAR files and change traffic hooks and rules'),
                    ('manage_assets', 'Can change ARTEX companies, their scope and assets'),
                    ('manage_system', 'Can change ARTEX agents, tools, MCP servers, skills, notifications and settings'),
                    ('view_raw', 'Can read raw traffic, LLM records, workspace files and stored secrets (audited)'),
                    ('replay_traffic', 'Can send captured requests again, outside the target gate (audited)'),
                    ('write_workspace', 'Can write, upload and delete files in the ARTEX workspace (audited)'),
                    ('weaken_guardrail', 'Can turn off approval guardrails, with a reason and the password (audited)'),
                ],
                'managed': False,
                'default_permissions': ('view',),
            },
        ),
    ]
