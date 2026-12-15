CREATE TABLE public."access" (
	id bigserial NOT NULL,
	ip_address varchar(108) NOT NULL,
	created_at timestamptz DEFAULT now() NULL,
	blocked_at timestamptz NULL,
	deleted_at timestamptz NULL,
	CONSTRAINT access_pk PRIMARY KEY (id)
);

