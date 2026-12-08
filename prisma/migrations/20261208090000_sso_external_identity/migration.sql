ALTER TABLE "User" ADD COLUMN "externalProvider" TEXT;
ALTER TABLE "User" ADD COLUMN "externalSubject" TEXT;
CREATE UNIQUE INDEX "User_externalProvider_externalSubject_key"
ON "User"("externalProvider", "externalSubject");

ALTER TABLE "Department" ADD COLUMN "externalProvider" TEXT;
ALTER TABLE "Department" ADD COLUMN "externalTenantId" TEXT;
ALTER TABLE "Department" ADD COLUMN "externalSubject" TEXT;
CREATE UNIQUE INDEX "Department_externalProvider_externalSubject_key"
ON "Department"("externalProvider", "externalSubject");
