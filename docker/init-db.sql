create database identity;
create user identity with password 'identity';
grant all privileges on database identity to identity;
alter database identity owner to identity;
