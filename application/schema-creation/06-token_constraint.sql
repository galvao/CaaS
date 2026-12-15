ALTER TABLE public."token" ADD CONSTRAINT token_access_fk FOREIGN KEY (access_id) REFERENCES public."access"(id);

