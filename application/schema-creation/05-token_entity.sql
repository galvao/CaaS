CREATE TABLE public."token" (
    access_id int8 NOT NULL,
    "key_string" char(97) NOT NULL,
    "password" char(97) NOT NULL,
    "contents" text NOT NULL,
    "usage" int2 NOT NULL,
    created_at timestamptz DEFAULT now() NULL,
    updated_at timestamptz NULL,
    expires_at timestamptz NOT NULL,
    renewed_at timestamptz NULL,
    deleted_at timestamptz NULL,
    CONSTRAINT token_pk PRIMARY KEY (access_id)
);

