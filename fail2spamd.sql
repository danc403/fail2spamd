-- Fail2Spamd Mirror Schema
-- Created by DanC403

CREATE TABLE IF NOT EXISTS `firewall_bans` (
  `id` INT(11) NOT NULL AUTO_INCREMENT,
  `ip_address` VARCHAR(45) NOT NULL,
  `jail_name` VARCHAR(100) NOT NULL,
  `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  INDEX (`ip_address`),
  INDEX (`jail_name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
