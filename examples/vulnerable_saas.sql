-- Example vulnerable Supabase & fintech migration for agent-gate demo
CREATE TABLE public.customer_invoices (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL,
    amount_cents integer NOT NULL
);

CREATE TABLE public.user_profiles (
    id uuid PRIMARY KEY,
    email text NOT NULL
);
ALTER TABLE public.user_profiles ENABLE ROW LEVEL SECURITY;
CREATE POLICY open_profiles ON public.user_profiles FOR SELECT USING (true);

INSERT INTO storage.buckets (id, name, public) VALUES ('kyc-passports', 'kyc-passports', true);

CREATE OR REPLACE FUNCTION public.admin_dump_users()
RETURNS SETOF public.user_profiles LANGUAGE sql SECURITY DEFINER AS $$
    SELECT * FROM public.user_profiles;
$$;
