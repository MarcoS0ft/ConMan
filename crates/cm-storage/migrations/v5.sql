-- v5: Optional named colour labels on connections and groups.
--
-- Stores a lowercase ColorLabel tag ('red'|'orange'|'yellow'|'green'|'teal'|
-- 'blue'|'purple'|'gray') or NULL (unset / inherit from ancestor group).
-- Readers fail soft on unknown stored text and map it to None.

ALTER TABLE connections ADD COLUMN color TEXT;
ALTER TABLE groups ADD COLUMN color TEXT;
