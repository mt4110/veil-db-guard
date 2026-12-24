-- Dedicated disposable local lab only. Apply as its database administrator.
CREATE TABLE public.veil_pool_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    work_id text NOT NULL UNIQUE,
    request_nonce text NOT NULL UNIQUE CHECK (request_nonce ~ '^[0-9a-f]{64}$'),
    payload text NOT NULL CHECK (payload = 'synthetic')
);
GRANT SELECT, INSERT ON public.veil_pool_events TO veil_app;
GRANT USAGE ON SEQUENCE public.veil_pool_events_id_seq TO veil_app;
