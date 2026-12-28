package service

import (
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
)

// hostSettingKeys describe this server rather than the configuration a backup carries:
// where the panel and the subscription listen, their certificates and public addresses.
var hostSettingKeys = []string{
	"webListen", "webDomain", "webPort", "webCertFile", "webKeyFile", "webBasePath",
	"subPath", "subJsonPath", "subClashPath",
	"subListen", "subDomain", "subPort", "subCertFile", "subKeyFile", "subURI", "subJsonURI", "subClashURI",
}

// readHostSettings returns this server's stored values. A missing key means the default is in use.
func readHostSettings() (map[string]string, error) {
	var rows []model.Setting
	if err := database.GetDB().Where("key IN ?", hostSettingKeys).Find(&rows).Error; err != nil {
		return nil, err
	}
	values := make(map[string]string, len(rows))
	for _, row := range rows {
		values[row.Key] = row.Value
	}
	return values, nil
}

// writeHostSettings puts them back over an imported database. A key this server had no
// row for loses the imported row, so the default stays in force here.
func writeHostSettings(values map[string]string) {
	s := &SettingService{}
	for _, key := range hostSettingKeys {
		var err error
		if value, had := values[key]; had {
			// drop duplicate rows first: saveSetting would update only one of them
			if err = database.GetDB().Where("key = ?", key).Delete(&model.Setting{}).Error; err == nil {
				err = s.saveSetting(key, value)
			}
		} else {
			err = database.GetDB().Where("key = ?", key).Delete(&model.Setting{}).Error
		}
		if err != nil {
			logger.Warningf("Import: could not keep this server's %s: %v", key, err)
		}
	}
}
