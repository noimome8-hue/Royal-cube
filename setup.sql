-- Adds new tables only. If a table name already exists, everything rolls back and nothing changes.
begin;
create table profiles(
 id uuid primary key references auth.users on delete cascade,
 uid bigint generated always as identity (start with 100001) unique,
 username text not null unique check (username ~ '^[a-z0-9_]{3,30}$'),
 name text not null check (char_length(name) between 1 and 60),
 bio text not null default '' check (char_length(bio)<=160),
 avatar_url text, cover_url text);
create table follows(
 follower_id uuid references profiles on delete cascade,
 following_id uuid references profiles on delete cascade,
 primary key(follower_id,following_id), check(follower_id<>following_id));
create table messages(
 id bigint generated always as identity primary key,
 sender_id uuid not null references profiles on delete cascade,
 receiver_id uuid not null references profiles on delete cascade,
 body text not null check (char_length(body) between 1 and 2000),
 created_at timestamptz not null default now(), read_at timestamptz);
create table app_owner(user_id uuid primary key references auth.users);
create table items(
 id uuid primary key default gen_random_uuid(),
 kind text not null check (kind in ('app','site')),
 name text not null, url text not null check (url like 'https://%'),
 description text not null default '', image_url text,
 created_at timestamptz not null default now());

create function is_owner() returns boolean language sql security definer stable set search_path=public
 as $$ select exists(select 1 from app_owner where user_id=auth.uid()) $$;

create function add_profile(u auth.users) returns void language plpgsql security definer set search_path=public as $$
declare n text := left(coalesce(u.raw_user_meta_data->>'full_name', split_part(u.email,'@',1), 'User'),60);
begin
 insert into profiles(id,username,name,avatar_url)
 values(u.id, 'user_'||left(replace(u.id::text,'-',''),12), n, u.raw_user_meta_data->>'avatar_url')
 on conflict (id) do nothing;
end $$;
revoke all on function add_profile(auth.users) from public, anon, authenticated;
create function on_new_user() returns trigger language plpgsql security definer set search_path=public
 as $$ begin perform add_profile(new); return new; end $$;
create trigger chatforai_new_user after insert on auth.users for each row execute function on_new_user();
select add_profile(u) from auth.users u;

alter table profiles enable row level security;
alter table follows enable row level security;
alter table messages enable row level security;
alter table app_owner enable row level security;
alter table items enable row level security;
create policy p_read on profiles for select to authenticated using (true);
create policy p_upd on profiles for update to authenticated using (id=auth.uid()) with check (id=auth.uid());
revoke update on profiles from anon, authenticated;
grant update(username,name,bio,avatar_url,cover_url) on profiles to authenticated;
create policy f_read on follows for select to authenticated using (true);
create policy f_add on follows for insert to authenticated with check (follower_id=auth.uid());
create policy f_del on follows for delete to authenticated using (follower_id=auth.uid());
create policy m_read on messages for select to authenticated using (auth.uid() in (sender_id,receiver_id));
create policy m_send on messages for insert to authenticated with check (sender_id=auth.uid()
 and exists(select 1 from follows where follower_id=auth.uid() and following_id=receiver_id));
create policy m_seen on messages for update to authenticated using (receiver_id=auth.uid()) with check (receiver_id=auth.uid());
revoke update on messages from anon, authenticated;
grant update(read_at) on messages to authenticated;
create policy i_read on items for select using (true);
create policy i_owner on items for all to authenticated using (is_owner()) with check (is_owner());

insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
 values('chatforai','chatforai',true,5242880,array['image/jpeg','image/png','image/webp']);
create policy cfa_upload on storage.objects for insert to authenticated
 with check (bucket_id='chatforai' and (storage.foldername(name))[1]=auth.uid()::text);
alter publication supabase_realtime add table messages;
commit;

-- After YOUR first Google sign-in, run this once with your email:
-- insert into app_owner select id from auth.users where email='you@example.com';
