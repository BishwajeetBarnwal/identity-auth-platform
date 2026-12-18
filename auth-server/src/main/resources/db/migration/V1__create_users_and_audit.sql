create table app_users (
    id               uuid          primary key,
    username         varchar(60)   not null,
    password_hash    varchar(100)  not null,
    roles            varchar(200)  not null,
    enabled          boolean       not null,
    failed_attempts  integer       not null default 0,
    locked_until     timestamp with time zone,
    created_at       timestamp with time zone not null,
    version          bigint        not null,
    constraint uk_app_users_username unique (username)
);

create table audit_events (
    id           uuid         primary key,
    type         varchar(30)  not null,
    principal    varchar(60)  not null,
    detail       varchar(255),
    occurred_at  timestamp with time zone not null
);

create index idx_audit_events_principal on audit_events (principal, occurred_at);
create index idx_audit_events_time on audit_events (occurred_at);
