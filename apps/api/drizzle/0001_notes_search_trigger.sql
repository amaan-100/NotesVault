CREATE OR REPLACE FUNCTION notes_search_vector_update() RETURNS trigger AS $$
BEGIN
  NEW.search_vector :=
    setweight(to_tsvector('english', coalesce(NEW.title, '')), 'A') ||
    setweight(to_tsvector('english', coalesce(NEW.content_text, '')), 'B') ||
    setweight(to_tsvector('english', coalesce(array_to_string(NEW.tags, ' '), '')), 'C');
  RETURN NEW;
END
$$ LANGUAGE plpgsql;
--> statement-breakpoint
DROP TRIGGER IF EXISTS notes_search_vector_trigger ON notes;
--> statement-breakpoint
CREATE TRIGGER notes_search_vector_trigger
BEFORE INSERT OR UPDATE OF title, content_text, tags ON notes
FOR EACH ROW EXECUTE FUNCTION notes_search_vector_update();
