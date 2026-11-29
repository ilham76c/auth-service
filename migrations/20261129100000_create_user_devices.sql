-- +goose Up

CREATE TABLE mydream.user_devices (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id INTEGER NOT NULL,
    device_id_hash VARCHAR(64) NOT NULL,
    device_name VARCHAR(255),
    browser VARCHAR(100),
    os VARCHAR(100),
    last_ip INET,
    last_login_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_user_devices_user
        FOREIGN KEY (user_id)
        REFERENCES mydream.users(id)
        ON DELETE CASCADE,

    CONSTRAINT uq_user_devices_user_device
        UNIQUE (user_id, device_id_hash)
);

CREATE INDEX idx_user_devices_user_id
    ON mydream.user_devices(user_id);

CREATE INDEX idx_user_devices_last_login_at
    ON mydream.user_devices(last_login_at);


-- +goose Down

DROP TABLE IF EXISTS mydream.user_devices;